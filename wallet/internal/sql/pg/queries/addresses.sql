-- name: InsertAddressSecret :exec
-- Inserts address secret information (private key and/or script) for imported
-- addresses.
-- Not used for derived addresses (their keys are derived from account key).
INSERT INTO address_secrets (
    address_id,
    encrypted_priv_key,
    encrypted_script
) VALUES (
    $1, $2, $3
);

-- name: GetAddressByScriptPubKey :one
-- Retrieves an address by its script pubkey and wallet.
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
    a.account_name,
    a.has_script,
    a.is_used,
    a.is_watch_only
FROM address_metadata AS a
WHERE a.script_pub_key = $1 AND a.wallet_id = $2;

-- name: GetAddressByScriptPubKeyWithBalance :one
-- Retrieve one address and sum its credits under the account aggregate's
-- rules. A separate statement lets metadata reads reuse their prepared plan.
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
    a.account_name,
    a.has_script,
    a.is_used,
    a.is_watch_only,
    (
        SELECT coalesce(sum(c.amount), 0)::BIGINT
        FROM eligible_address_credits AS c
        WHERE c.address_id = a.id AND c.wallet_id = a.wallet_id
    ) AS balance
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
    acc.account_name,
    (s.encrypted_script IS NOT NULL)::BOOLEAN AS has_script,
    exists(
        SELECT 1
        FROM utxos AS u
        WHERE u.address_id = a.id
    ) AS is_used,
    -- Root mode or absent raw private material determines effective custody.
    (
        w.is_watch_only
        OR (
            NOT a.is_derived
            AND coalesce(octet_length(s.encrypted_priv_key), 0) = 0
        )
    )::BOOLEAN AS is_watch_only
FROM addresses AS a
INNER JOIN wallets AS w ON a.wallet_id = w.id
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
LEFT JOIN key_scopes AS ks ON acc.scope_id = ks.id
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE
    a.wallet_id = sqlc.arg('wallet_id')
    AND a.script_pub_key = any(sqlc.arg('script_pub_keys')::BYTEA []);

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
WHERE a.wallet_id = $1 AND a.script_pub_key = $2;

-- name: GetAddressSecretByID :one
-- Retrieves secret information for an address using its durable SQL row ID.
SELECT
    a.id AS address_id,
    s.encrypted_priv_key,
    s.encrypted_script
FROM addresses AS a
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE a.wallet_id = $1 AND a.id = $2;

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

-- name: ListAddressesByAccount :many
-- Lists HD-derived addresses for an account identified by wallet_id, key scope
-- (purpose/coin_type), and account name, ordered by address ID.
--
-- Performance:
-- - The scalar subquery resolves the account once, so the page is a range
--   scan of idx_derived_addresses_account_address that already yields
--   address ID order. The scan stops after page_limit rows instead of joining
--   and sorting every derived address in the wallet on each page.
-- - Address IDs start at 1, so a NULL cursor becomes 0 and keeps the cursor a
--   sargable range bound instead of an OR that disables the index range.
-- - a.id repeats the cursor bound because the planner may merge-join on the
--   addresses primary key; the bound starts that scan at the page.
-- - is_used is still derived from utxos (ADR 0011), but through a lateral
--   probe that reads one idx_utxos_by_address entry per listed address. With
--   a plain EXISTS the planner builds a hash over the entire utxos table on
--   every page instead.
SELECT
    a.id,
    da.address_id AS derived_address_id,
    da.account_id,
    acc.account_number,
    acc.account_name,
    -- Receiving admission uses the account already joined by this query.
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
    (s.encrypted_script IS NOT NULL)::BOOLEAN AS has_script,
    (used.address_id IS NOT NULL)::BOOLEAN AS is_used
FROM derived_addresses AS da
INNER JOIN addresses AS a ON da.address_id = a.id
INNER JOIN accounts AS acc ON da.account_id = acc.id
INNER JOIN key_scopes AS ks ON acc.scope_id = ks.id
INNER JOIN wallets AS w ON acc.wallet_id = w.id
LEFT JOIN address_secrets AS s ON a.id = s.address_id
LEFT JOIN LATERAL (
    SELECT u.address_id
    FROM utxos AS u
    WHERE u.address_id = a.id
    -- Every candidate shares this key; the ordering only satisfies AM09.
    ORDER BY u.address_id
    LIMIT 1
) AS used ON TRUE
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
    -- sqlc.arg()/sqlc.narg() calls are bind parameters, not column
    -- references; the RF02 suppression below silences a false-positive
    -- from sqlfluff, which cannot distinguish sqlc pseudo-functions
    -- from column names in a multi-table JOIN context.
    AND da.address_id > coalesce(sqlc.narg('cursor_id')::BIGINT, 0) -- noqa: RF02
    AND a.id > coalesce(sqlc.narg('cursor_id')::BIGINT, 0) -- noqa: RF02
ORDER BY da.address_id
LIMIT sqlc.arg('page_limit')::BIGINT;

-- name: ListAddressScriptsByAccount :many
SELECT
    a.id,
    a.script_pub_key,
    a.script_type_id,
    (s.encrypted_script IS NOT NULL)::BOOLEAN AS has_script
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
    AND da.address_id > coalesce(sqlc.narg('cursor_id')::BIGINT, 0) -- noqa: RF02
    AND a.id > coalesce(sqlc.narg('cursor_id')::BIGINT, 0) -- noqa: RF02
ORDER BY da.address_id -- Keep the script-only page in cursor order.
LIMIT sqlc.arg('page_limit')::BIGINT;

-- name: ListAddressBalancesByAccount :many
-- Sums the current credits of each address in one account.
--
-- How:
-- - Counts the same credits as ListUtxos for this account: published
--   creators that are eligible and not claimed by an eligible spender.
-- - Drops credits whose creator is conflict-affected, matching the
--   has_conflicting_tx exclusion applied by ListAddresses balances.
-- - Addresses without counted credits produce no row.
-- Performance:
-- - The scalar subquery resolves the account once; credits are reached
--   through idx_derived_addresses_account_address and idx_utxos_by_address,
--   so other accounts' credits are never read.
-- - Confirmed creators are always eligible and never conflict-affected, so
--   the block_height guards skip both view probes for them. Without the
--   guards a generic plan probes the conflict view for every credit.
-- - Aggregating in SQL returns one row per funded address instead of one
--   row per credit.
SELECT
    a.script_pub_key,
    sum(u.amount)::BIGINT AS balance
FROM derived_addresses AS da
INNER JOIN addresses AS a ON da.address_id = a.id
INNER JOIN eligible_address_credits AS u ON a.id = u.address_id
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
GROUP BY a.id;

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
    (s.encrypted_script IS NOT NULL)::BOOLEAN AS has_script
FROM derived_addresses AS da
INNER JOIN addresses AS a ON da.address_id = a.id
INNER JOIN accounts AS acc ON da.account_id = acc.id
INNER JOIN key_scopes AS ks ON acc.scope_id = ks.id
INNER JOIN wallets AS w ON a.wallet_id = w.id
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE
    da.account_id = sqlc.arg('account_id')
    AND da.address_branch = sqlc.arg('address_branch')::SMALLINT
    AND NOT EXISTS (
        SELECT 1
        FROM utxos AS u
        WHERE u.address_id = da.address_id
    )
ORDER BY da.address_index
LIMIT 1;

-- name: ListRawImportedAddresses :many
-- Lists raw imported addresses in a wallet, ordered by address ID.
SELECT
    a.id,
    NULL::BIGINT AS derived_address_id,
    NULL::BIGINT AS account_id,
    NULL::BIGINT AS account_number,
    NULL::BIGINT AS purpose,
    NULL::BIGINT AS coin_type,
    a.script_type_id,
    NULL::SMALLINT AS address_branch,
    NULL::BIGINT AS address_index,
    a.is_derived,
    NULL::BOOLEAN AS account_is_derived,
    a.script_pub_key,
    a.pub_key,
    a.created_at,
    NULL::BIGINT AS master_fingerprint,
    NULL::TEXT AS account_name,
    (s.encrypted_script IS NOT NULL)::BOOLEAN AS has_script,
    exists(
        SELECT 1
        FROM utxos AS u
        WHERE u.address_id = a.id
    ) AS is_used,
    -- Root mode or absent raw private material determines effective custody.
    (
        w.is_watch_only
        OR (
            NOT a.is_derived
            AND coalesce(octet_length(s.encrypted_priv_key), 0) = 0
        )
    )::BOOLEAN AS is_watch_only
FROM addresses AS a
INNER JOIN wallets AS w ON a.wallet_id = w.id
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE
    a.wallet_id = sqlc.arg('wallet_id')
    AND a.is_derived = FALSE
    AND (
        sqlc.narg('cursor_id')::BIGINT IS NULL -- noqa: RF02
        OR a.id > sqlc.narg('cursor_id')::BIGINT -- noqa: RF02
    )
ORDER BY a.id
LIMIT sqlc.arg('page_limit')::BIGINT;

-- name: ListRawImportedAddressScripts :many
SELECT
    a.id,
    a.script_pub_key,
    a.script_type_id,
    (s.encrypted_script IS NOT NULL)::BOOLEAN AS has_script
FROM addresses AS a
LEFT JOIN address_secrets AS s ON a.id = s.address_id
WHERE
    a.wallet_id = sqlc.arg('wallet_id')
    AND a.is_derived = FALSE
    AND (
        sqlc.narg('cursor_id')::BIGINT IS NULL -- noqa: RF02
        OR a.id > sqlc.narg('cursor_id')::BIGINT -- noqa: RF02
    )
ORDER BY a.id -- Keep the script-only page in cursor order.
LIMIT sqlc.arg('page_limit')::BIGINT;

-- name: ListAddressDetailsByIDs :many
-- Enrich an already selected address page without reapplying its cursor.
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
    a.account_name,
    a.has_script,
    a.is_used,
    a.is_watch_only
FROM address_metadata AS a
WHERE a.wallet_id = sqlc.arg('wallet_id') AND a.id = any(sqlc.arg('address_ids')::BIGINT [])
ORDER BY a.id;

-- name: LoadWatchSet :many
-- One statement loads both collections from the same snapshot without a
-- separate read transaction or second database round trip.
-- The row kind separates the two collections without multiplying them; NULLs
-- occupy fields that do not apply. The outpoint arm uses the same eligibility
-- view as the recovery query while projecting only the outpoint identity.
SELECT
    FALSE AS is_outpoint,
    a.script_pub_key,
    NULL::BYTEA AS tx_hash,
    NULL::BIGINT AS output_index
FROM addresses AS a
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
WHERE
    a.wallet_id = sqlc.arg('wallet_id')
    AND (NOT a.is_derived OR NOT acc.no_chain_sync)
UNION ALL
SELECT
    TRUE AS is_outpoint,
    NULL::BYTEA AS script_pub_key,
    tx_hash,
    output_index
FROM outputs_to_watch
WHERE wallet_id = sqlc.arg('wallet_id');
