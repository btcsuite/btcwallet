-- name: InsertUtxo :one
-- Inserts a new UTXO row and returns its database ID.
--
-- How:
-- - Writes only the utxos table using already-resolved transaction and address
--   IDs.
-- - Rejoins addresses so the insert only succeeds if the provided address ID
--   belongs to the same wallet.
-- Performance:
-- - Single-row insert. The main cost is the wallet-ownership validation join
--   plus FK and uniqueness checks.
INSERT INTO utxos (
    tx_id,
    output_index,
    amount,
    address_id
) SELECT
    t.id AS tx_id,
    sqlc.arg('output_index') AS output_index,
    sqlc.arg('amount') AS amount,
    a.id AS address_id
FROM addresses AS a
CROSS JOIN transactions AS t
WHERE
    t.id = sqlc.arg('tx_id')
    AND t.wallet_id = sqlc.arg('wallet_id')
    AND t.tx_status IN (0, 1)
    AND
    a.id = sqlc.arg('address_id')
    AND a.wallet_id = sqlc.arg('wallet_id')
RETURNING id;

-- name: GetUtxoIDByOutpoint :one
-- Retrieves the database ID for a current UTXO by its outpoint.
--
-- How:
-- - Joins transactions on `id` so callers can address a UTXO by
--   network outpoint (`tx_hash`, `output_index`) instead of the internal row ID.
-- - Restricts the result to unspent outputs whose parent transaction is still
--   `pending` or `published`.
-- - Rejoins addresses so helper lookups do not return rows whose credited
--   address does not actually belong to the wallet.
-- - Supplies the stable internal row ID for lease writes.
-- Performance:
-- - Uses the wallet-scoped transaction hash lookup first, then narrows to the
--   unique `(tx_id, output_index)` outpoint.
SELECT u.id
FROM transactions AS t
INNER JOIN utxos AS u ON t.id = u.tx_id
INNER JOIN addresses AS a ON u.address_id = a.id
WHERE
    t.wallet_id = $1
    AND a.wallet_id = $1
    AND t.tx_hash = $2
    AND u.output_index = $3
    AND EXISTS (
        SELECT 1 FROM eligible_transactions AS eligible
        WHERE eligible.wallet_id = t.wallet_id AND eligible.id = t.id
    )
    -- All eligible claimants reserve the credit, even without prior ownership.
    AND NOT EXISTS (
        SELECT 1 FROM tx_inputs AS claim
        INNER JOIN eligible_transactions AS claimant
            ON claim.wallet_id = claimant.wallet_id AND claim.tx_id = claimant.id
        WHERE
            claim.wallet_id = t.wallet_id AND claim.prev_tx_hash = t.tx_hash
            AND claim.prev_output_index = u.output_index
    );

-- name: LoadUtxoCacheRows :many
-- Loads the wallet's complete point-visible view for startup or a write.
-- Keep pending credits for explicit chaining and carry lease deadlines so
-- the Store can apply listing and expiration rules from the same view.
-- Resolve eligible pending claims before enriching the surviving outputs.
-- Confirmed transactions are published by constraint.
WITH unconfirmed_eligible AS MATERIALIZED (
    SELECT t.id
    FROM transactions AS t
    WHERE
        t.wallet_id = sqlc.arg('wallet_id')
        AND t.block_height IS NULL
        AND t.tx_status IN (0, 1)
        AND EXISTS (
            SELECT 1 FROM eligible_transactions AS eligible
            WHERE eligible.wallet_id = t.wallet_id AND eligible.id = t.id
        )
),

unspent AS (
    SELECT
        t.id AS tx_id,
        t.tx_hash,
        u.id AS utxo_id,
        u.output_index,
        u.amount,
        u.address_id,
        t.received_time,
        t.is_coinbase,
        t.block_height,
        t.tx_status
    FROM transactions AS t
    INNER JOIN utxos AS u ON t.id = u.tx_id
    WHERE
        t.wallet_id = sqlc.arg('wallet_id')
        -- Pending credits support explicit chaining without entering discovery.
        AND t.tx_status IN (0, 1)
        AND (
            t.block_height IS NOT NULL
            OR t.id IN (SELECT ue.id FROM unconfirmed_eligible AS ue)
        )
        -- All eligible claimants reserve the credit, even without prior
        -- ownership.
        AND NOT EXISTS (
            SELECT 1 FROM tx_inputs AS claim
            INNER JOIN transactions AS spender
                ON
                    claim.wallet_id = spender.wallet_id
                    AND claim.tx_id = spender.id
            WHERE
                claim.wallet_id = sqlc.arg('wallet_id')
                AND claim.prev_tx_hash = t.tx_hash
                AND claim.prev_output_index = u.output_index
                AND (
                    spender.block_height IS NOT NULL
                    OR (
                        spender.tx_status IN (0, 1)
                        AND spender.id IN (
                            SELECT ue.id FROM unconfirmed_eligible AS ue
                        )
                    )
                )
        )

)

SELECT
    u.tx_hash,
    u.output_index,
    u.amount,
    a.script_pub_key,
    u.received_time,
    u.is_coinbase,
    u.block_height,
    a.is_derived AS address_is_derived,
    da.address_id AS derived_address_id,
    da.account_id,
    acc.is_derived AS account_is_derived,
    acc.account_number,
    a.script_type_id AS type_id,
    ks.purpose,
    ks.coin_type,
    acc.account_name,
    l.expires_at,
    (u.tx_status = 1)::BOOLEAN AS is_published,
    (asec.encrypted_script IS NOT NULL)::BOOLEAN AS has_script,
    (
        NOT a.is_derived
        AND coalesce(octet_length(asec.encrypted_priv_key), 0) = 0
    )::BOOLEAN AS raw_is_watch_only,
    -- A NULL deadline can also belong to a lease that never expires.
    (l.utxo_id IS NOT NULL)::BOOLEAN AS has_lease,
    (
        u.block_height IS NULL
        AND EXISTS (
            SELECT 1 FROM conflict_affected_transactions AS affected
            WHERE
                affected.wallet_id = sqlc.arg('wallet_id')
                AND affected.id = u.tx_id
        )
    )::BOOLEAN AS has_conflicting_tx
FROM unspent AS u
INNER JOIN addresses AS a ON u.address_id = a.id
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
LEFT JOIN key_scopes AS ks ON acc.scope_id = ks.id
LEFT JOIN utxo_leases AS l ON u.utxo_id = l.utxo_id
LEFT JOIN address_secrets AS asec ON a.id = asec.address_id
WHERE a.wallet_id = sqlc.arg('wallet_id');

-- name: Balance :one
-- Returns the total and locked value represented by the wallet's current
-- unspent UTXO set.
--
-- How:
-- - Starts from wallet-scoped unspent outputs and rejoins transactions plus
--   wallet_sync_states for confirmation math.
-- - Rejoins addresses for ownership validation and key scope filters; account
--   filters use derived_addresses/accounts when requested.
-- - Applies optional confirmation-range and coinbase-maturity policy directly
--   inside the aggregate query so callers can request factual or policy-shaped
--   balance reads through one public method.
-- - Returns both the total matching value and the locked subset covered by
--   active leases after the same filters are applied.
-- Performance:
-- - Executes as one aggregate over wallet-scoped outputs whose parent
--   transaction is still `pending` or `published`.
-- - Uses a filtered aggregate over active leases rather than issuing a second
--   query for the locked subset.
-- - Uses the address/account/scope joins to keep ownership validation and
--   account filtering in one pass.
SELECT
    (coalesce(sum(u.amount), 0))::BIGINT AS total_balance,
    (coalesce(
        sum(u.amount) FILTER (
            WHERE EXISTS (
                SELECT 1
                FROM utxo_leases AS l
                WHERE
                    l.wallet_id = t.wallet_id
                    AND l.utxo_id = u.id
                    AND (
                        l.expires_at IS NULL
                        OR l.expires_at > sqlc.arg('now_utc')::TIMESTAMP
                    )
            )
        ),
        0
    ))::BIGINT AS locked_balance
FROM transactions AS t
INNER JOIN utxos AS u ON t.id = u.tx_id
INNER JOIN addresses AS a ON u.address_id = a.id
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
LEFT JOIN key_scopes AS ks ON acc.scope_id = ks.id
LEFT JOIN wallet_sync_states AS s ON t.wallet_id = s.wallet_id
WHERE
    t.wallet_id = sqlc.arg('wallet_id')
    AND a.wallet_id = sqlc.arg('wallet_id')
    AND EXISTS (
        SELECT 1 FROM eligible_transactions AS eligible
        WHERE eligible.wallet_id = t.wallet_id AND eligible.id = t.id
    )
    -- All eligible claimants reserve the credit, even without prior ownership.
    AND NOT EXISTS (
        SELECT 1 FROM tx_inputs AS claim
        INNER JOIN eligible_transactions AS claimant
            ON claim.wallet_id = claimant.wallet_id AND claim.tx_id = claimant.id
        WHERE
            claim.wallet_id = t.wallet_id AND claim.prev_tx_hash = t.tx_hash
            AND claim.prev_output_index = u.output_index
    )
    AND NOT EXISTS (
        SELECT 1 FROM conflict_affected_transactions AS affected
        WHERE affected.wallet_id = t.wallet_id AND affected.id = t.id
    )
    AND (
        (a.is_derived = FALSE AND da.address_id IS NULL)
        OR (
            a.is_derived
            AND da.address_id IS NOT NULL
            AND acc.id IS NOT NULL
            AND (
                -- Supplied keys may carry either numbered or numberless identity.
                acc.is_derived = FALSE OR acc.account_number IS NOT NULL
            )
        )
    )
    AND (
        sqlc.narg('purpose')::BIGINT IS NULL
        OR ks.purpose = sqlc.narg('purpose')::BIGINT
    )
    AND (
        sqlc.narg('coin_type')::BIGINT IS NULL
        OR ks.coin_type = sqlc.narg('coin_type')::BIGINT
    )
    AND (
        sqlc.narg('account_number')::BIGINT IS NULL
        OR (
            -- Restrict numeric balance lookups to wallet-derived accounts.
            acc.is_derived = TRUE
            AND acc.account_number = sqlc.narg('account_number')::BIGINT
        )
    )
    AND (
        sqlc.narg('account_name')::TEXT IS NULL
        OR acc.account_name = sqlc.narg('account_name')::TEXT
    )
    AND (
        sqlc.narg('min_confirms')::INTEGER IS NULL
        OR sqlc.narg('min_confirms')::INTEGER = 0
        OR (
            CASE
                WHEN t.block_height IS NULL THEN 0
                WHEN s.synced_height IS NULL THEN NULL
                WHEN t.block_height > s.synced_height THEN NULL
                ELSE s.synced_height - t.block_height + 1
            END
        ) >= sqlc.narg('min_confirms')::INTEGER
    )
    AND (
        sqlc.narg('max_confirms')::INTEGER IS NULL
        OR (
            CASE
                WHEN t.block_height IS NULL THEN 0
                WHEN s.synced_height IS NULL THEN NULL
                WHEN t.block_height > s.synced_height THEN NULL
                ELSE s.synced_height - t.block_height + 1
            END
        ) <= sqlc.narg('max_confirms')::INTEGER
    )
    AND (
        sqlc.narg('coinbase_maturity')::INTEGER IS NULL
        OR sqlc.narg('coinbase_maturity')::INTEGER = 0
        OR NOT t.is_coinbase
        OR (
            CASE
                WHEN t.block_height IS NULL THEN 0
                WHEN s.synced_height IS NULL THEN NULL
                WHEN t.block_height > s.synced_height THEN NULL
                ELSE s.synced_height - t.block_height + 1
            END
        ) >= sqlc.narg('coinbase_maturity')::INTEGER
    );

-- name: DeleteUtxosByTxID :execrows
-- Deletes all UTXO rows created by the provided transaction ID.
--
-- How:
-- - Removes outputs by the parent transaction's internal ID after callers have
--   already decided the transaction row itself may be deleted.
-- Performance:
-- - Uses the `(tx_id)` index to keep the delete bounded to one transaction's
--   outputs, then rechecks wallet ownership through the parent transaction.
DELETE FROM utxos AS u
WHERE
    u.tx_id = $2
    AND EXISTS (
        SELECT 1
        FROM transactions AS t
        WHERE t.id = u.tx_id AND t.wallet_id = $1
    );

-- name: ListOutputsToWatch :many
-- Lists the outputs a recovery rescan must keep watching for one wallet.
-- Use the funding raw_tx to recover each on-chain output script,
-- including bare multisig credits whose owning address uses a different
-- script. Both watch readers inline the outputs_to_watch eligibility, so the
-- view itself no longer has a reader. It stays only because dropping it needs
-- a migration, and its definition must be kept in step with these filters.
-- Foreign inputs of the owned branch follow with the spender's raw_tx and
-- input_index, so the caller can derive the spent output's script from the
-- input. The branch matches LoadWatchSet: eligible unmined rows that create or
-- spend a credit, plus their recorded unmined ancestors, all eligible by
-- construction. Inputs that spend a wallet credit are left to the credit arm.
WITH RECURSIVE owned_branch (id) AS (
    -- Seed with the eligible unmined rows the wallet owns: they create a
    -- credit or spend one.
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
    FROM owned_branch AS child
    INNER JOIN tx_inputs AS claim
        ON claim.wallet_id = sqlc.arg('wallet_id') AND child.id = claim.tx_id
    INNER JOIN transactions AS parent
        ON
            claim.wallet_id = parent.wallet_id
            AND claim.prev_tx_hash = parent.tx_hash
    WHERE parent.block_height IS NULL AND parent.tx_status IN (0, 1)
)

SELECT
    t.tx_hash,
    -- Widen to the input arm's prev_output_index type.
    u.output_index::BIGINT AS output_index,
    t.raw_tx,
    -- Keep the column non-null like SQLite, so -1 marks a credit row.
    (-1)::BIGINT AS input_index,
    0::BIGINT AS spender_id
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
SELECT
    claim.prev_tx_hash AS tx_hash,
    claim.prev_output_index AS output_index,
    spender.raw_tx,
    claim.input_index,
    spender.id AS spender_id
FROM owned_branch AS branch
INNER JOIN transactions AS spender
    ON spender.wallet_id = sqlc.arg('wallet_id') AND branch.id = spender.id
INNER JOIN tx_inputs AS claim
    ON spender.wallet_id = claim.wallet_id AND spender.id = claim.tx_id
WHERE
    NOT EXISTS (
        SELECT 1
        FROM utxos AS u
        INNER JOIN transactions AS parent ON u.tx_id = parent.id
        WHERE
            parent.wallet_id = claim.wallet_id
            AND parent.tx_hash = claim.prev_tx_hash
            AND u.output_index = claim.prev_output_index
    )
ORDER BY tx_hash, output_index;
