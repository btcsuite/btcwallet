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
-- - Exists separately from GetUtxoByOutpoint because mutation helpers often
--   need the stable internal UTXO row ID without reading the full public UTXO
--   payload.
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

-- name: GetUtxoFastByOutpoint :one
-- Retrieves one candidate UTXO without expanding recursive eligibility views.
--
-- How:
-- - Resolves the outpoint via wallet-scoped tx hash and unique outpoint index,
--   selecting wallet_sync_states.synced_height inline for confirmation math.
-- - Probes tx_inputs once to classify live claims: 0 = no live claim, 1 =
--   unconfirmed live claim only, 2 = confirmed claim.
-- - Callers return directly for confirmed unspent credits (claim_state = 0),
--   return not-found for confirmed spends (claim_state = 2), and fall back to
--   GetUtxoByOutpoint for unconfirmed creators or live unconfirmed claims.
-- Performance:
-- - Avoids recursive-CTE plan initialization on misses and confirmed lookups.
SELECT -- noqa: ST06
    t.tx_hash,
    u.output_index,
    u.amount,
    a.script_pub_key,
    t.received_time,
    t.is_coinbase,
    t.block_height,
    -- Cast non-null BIGINT so database/sql scans int64 without string formatting.
    coalesce(s.synced_height, -1)::BIGINT AS synced_height,
    a.is_derived AS address_is_derived,
    da.address_id AS derived_address_id,
    da.account_id,
    acc.is_derived AS account_is_derived,
    acc.account_number,
    a.script_type_id AS type_id,
    ks.purpose,
    ks.coin_type,
    acc.account_name,
    (asec.encrypted_script IS NOT NULL)::BOOLEAN AS has_script,
    (
        NOT a.is_derived
        AND coalesce(octet_length(asec.encrypted_priv_key), 0) = 0
    )::BOOLEAN AS raw_is_watch_only,
    coalesce(
        l.utxo_id IS NOT NULL
        AND (
            l.expires_at IS NULL
            OR l.expires_at > sqlc.arg('now_utc')::TIMESTAMP
        ), FALSE
    )::BOOLEAN AS is_locked,
    FALSE::BOOLEAN AS has_conflicting_tx,
    -- Classify live claims in one indexed probe (0=none, 1=unconfirmed,
    -- 2=confirmed) so callers can resolve confirmed credits without views.
    coalesce((
        SELECT max(CASE WHEN spender.block_height IS NOT NULL THEN 2 ELSE 1 END)
        FROM tx_inputs AS claim
        INNER JOIN transactions AS spender
            ON claim.wallet_id = spender.wallet_id AND claim.tx_id = spender.id
        WHERE
            claim.wallet_id = t.wallet_id
            AND claim.prev_tx_hash = t.tx_hash
            AND claim.prev_output_index = u.output_index
            AND spender.tx_status IN (0, 1)
    ), 0)::INTEGER AS claim_state
FROM transactions AS t
INNER JOIN utxos AS u ON t.id = u.tx_id
INNER JOIN addresses AS a ON u.address_id = a.id
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
LEFT JOIN key_scopes AS ks ON acc.scope_id = ks.id
LEFT JOIN utxo_leases AS l ON u.id = l.utxo_id
LEFT JOIN address_secrets AS asec ON a.id = asec.address_id
LEFT JOIN wallet_sync_states AS s ON t.wallet_id = s.wallet_id
WHERE
    t.wallet_id = sqlc.arg('wallet_id')
    AND a.wallet_id = sqlc.arg('wallet_id')
    AND t.tx_hash = sqlc.arg('tx_hash')
    AND u.output_index = sqlc.arg('output_index')
    AND t.tx_status IN (0, 1);

-- name: GetUtxoByOutpoint :one
-- Retrieves a single unspent UTXO by its outpoint.
--
-- How:
-- - Joins utxos -> transactions on `tx_id` to resolve the outpoint
--   from tx hash plus output index.
-- - Joins addresses directly for wallet ownership and optional account
--   metadata through derived_addresses.
-- - Returns leased and unleased outputs alike because leasing affects coin
--   selection, not whether the UTXO exists.
-- - Treats outputs from unmined `pending` and `published` parent transactions
--   as part of the wallet's current UTXO set.
-- Performance:
-- - The wallet-scoped tx hash lookup and unique outpoint constraint keep the
--   join fanout to at most one candidate output.
SELECT -- noqa: ST06
    t.tx_hash,
    u.output_index,
    u.amount,
    a.script_pub_key,
    t.received_time,
    t.is_coinbase,
    t.block_height,
    -- Cast non-null BIGINT so database/sql scans int64 without string formatting.
    coalesce(s.synced_height, -1)::BIGINT AS synced_height,
    -- Enrichment columns derived from the ownership joins below.
    a.is_derived AS address_is_derived,
    da.address_id AS derived_address_id,
    da.account_id,
    acc.is_derived AS account_is_derived,
    acc.account_number,
    a.script_type_id AS type_id,
    ks.purpose, -- script type, used for coin selection
    ks.coin_type, -- BIP-43 key scope purpose
    acc.account_name, -- BIP-43 key scope coin type
    -- has_script: the credited address has a persisted encrypted script (e.g. a
    -- P2WSH script-only import). LEFT JOIN, so addresses with no secret report
    -- FALSE instead of being dropped.
    (asec.encrypted_script IS NOT NULL)::BOOLEAN AS has_script,
    -- Raw custody depends on address key material; HD custody is resolved in Go.
    (
        NOT a.is_derived
        AND coalesce(octet_length(asec.encrypted_priv_key), 0) = 0
    )::BOOLEAN AS raw_is_watch_only,
    -- is_locked: TRUE when an active (non-expired) lease exists for this output.
    -- now_utc is a caller-supplied current UTC timestamp used for the lease
    -- expiry comparison; passed in rather than read from the DB clock so results
    -- are deterministic/testable and consistent with the Balance/lease queries.
    coalesce(
        l.utxo_id IS NOT NULL
        AND (
            l.expires_at IS NULL
            OR l.expires_at > sqlc.arg('now_utc')::TIMESTAMP
        ), FALSE
    )::BOOLEAN AS is_locked,
    -- Report competing transactions affecting the creator or unconfirmed ancestors.
    (EXISTS (
        SELECT 1 FROM conflict_affected_transactions AS affected
        WHERE affected.wallet_id = t.wallet_id AND affected.id = t.id
    ))::BOOLEAN AS has_conflicting_tx,
    -- Placeholder matching GetUtxoFastByOutpointRow for direct Go conversion;
    -- callers must only inspect claim_state on the fast-path probe result.
    0::INTEGER AS claim_state
FROM transactions AS t
INNER JOIN utxos AS u ON t.id = u.tx_id -- INNER joins enforce wallet ownership
INNER JOIN addresses AS a ON u.address_id = a.id
LEFT JOIN derived_addresses AS da ON a.id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
LEFT JOIN key_scopes AS ks ON acc.scope_id = ks.id
LEFT JOIN utxo_leases AS l ON u.id = l.utxo_id -- LEFT joins: optional enrichment
LEFT JOIN address_secrets AS asec ON a.id = asec.address_id
LEFT JOIN wallet_sync_states AS s ON t.wallet_id = s.wallet_id
WHERE
    t.wallet_id = sqlc.arg('wallet_id')
    AND a.wallet_id = sqlc.arg('wallet_id')
    AND t.tx_hash = sqlc.arg('tx_hash')
    AND u.output_index = sqlc.arg('output_index')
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

-- name: ListUtxos :many
-- Lists unspent UTXOs that match the provided filters.
--
-- How:
-- - Evaluates eligibility once for unconfirmed creators and spenders.
--   Confirmed transactions satisfy check_confirmed_published and skip
--   eligibility and recursive conflict checks.
-- - Anti-joins live claims, then materializes enrichment and synced height.
--   Applying optional filters afterward preserves PostgreSQL generic hash joins.
-- - Lists published credits, including leased and immature coinbase outputs.
--   Pending credits stay out of discovery but remain available to point reads.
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
        t.block_height
    FROM transactions AS t
    INNER JOIN utxos AS u ON t.id = u.tx_id
    WHERE
        t.wallet_id = sqlc.arg('wallet_id')
        -- Pending credits support explicit chaining without entering discovery.
        AND t.tx_status = 1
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
),

enriched AS MATERIALIZED (
    SELECT
        u.tx_hash,
        u.output_index,
        u.amount,
        a.script_pub_key,
        u.received_time,
        u.is_coinbase,
        u.block_height,
        s.synced_height,
        a.is_derived AS address_is_derived,
        da.address_id AS derived_address_id,
        da.account_id,
        acc.is_derived AS account_is_derived,
        acc.account_number,
        a.script_type_id AS type_id,
        ks.purpose,
        ks.coin_type,
        acc.account_name,
        (asec.encrypted_script IS NOT NULL)::BOOLEAN AS has_script,
        (
            NOT a.is_derived
            AND coalesce(octet_length(asec.encrypted_priv_key), 0) = 0
        )::BOOLEAN AS raw_is_watch_only,
        coalesce(
            l.utxo_id IS NOT NULL
            AND (
                l.expires_at IS NULL
                OR l.expires_at > sqlc.arg('now_utc')::TIMESTAMP
            ), FALSE
        )::BOOLEAN AS is_locked,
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
    LEFT JOIN wallet_sync_states AS s ON s.wallet_id = sqlc.arg('wallet_id')
    WHERE a.wallet_id = sqlc.arg('wallet_id')
)

SELECT -- noqa: ST06
    e.tx_hash,
    e.output_index,
    e.amount,
    e.script_pub_key,
    e.received_time,
    e.is_coinbase,
    e.block_height,
    -- Cast non-null BIGINT so database/sql scans int64 without string formatting.
    coalesce(e.synced_height, -1)::BIGINT AS synced_height,
    e.address_is_derived,
    e.derived_address_id,
    e.account_id,
    e.account_is_derived,
    e.account_number,
    e.type_id,
    e.purpose,
    e.coin_type,
    e.account_name,
    e.has_script,
    e.raw_is_watch_only,
    e.is_locked,
    e.has_conflicting_tx
FROM enriched AS e
WHERE
    (
        sqlc.narg('purpose')::BIGINT IS NULL
        OR e.purpose = sqlc.narg('purpose')::BIGINT
    )
    AND (
        sqlc.narg('coin_type')::BIGINT IS NULL
        OR e.coin_type = sqlc.narg('coin_type')::BIGINT
    )
    AND (
        sqlc.narg('account_number')::BIGINT IS NULL
        OR e.account_number = sqlc.narg('account_number')::BIGINT
    )
    AND (
        sqlc.narg('account_name')::TEXT IS NULL
        OR e.account_name = sqlc.narg('account_name')::TEXT
    )
    AND (
        sqlc.narg('min_confirms')::INTEGER IS NULL
        OR sqlc.narg('min_confirms')::INTEGER = 0
        OR (
            CASE
                WHEN e.block_height IS NULL THEN 0
                WHEN e.synced_height IS NULL THEN NULL
                WHEN e.block_height > e.synced_height THEN NULL
                ELSE e.synced_height - e.block_height + 1
            END
        ) >= sqlc.narg('min_confirms')::INTEGER
    )
    AND (
        sqlc.narg('max_confirms')::INTEGER IS NULL
        OR (
            CASE
                WHEN e.block_height IS NULL THEN 0
                WHEN e.synced_height IS NULL THEN NULL
                WHEN e.block_height > e.synced_height THEN NULL
                ELSE e.synced_height - e.block_height + 1
            END
        ) <= sqlc.narg('max_confirms')::INTEGER
    )
ORDER BY e.amount, e.tx_hash, e.output_index;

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
            -- Select imported accounts too when their account number matches.
            acc.account_number = sqlc.narg('account_number')::BIGINT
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
-- script. Both watch readers share the view's eligibility.
SELECT
    tx_hash,
    output_index,
    raw_tx
FROM outputs_to_watch
WHERE wallet_id = sqlc.arg('wallet_id')
ORDER BY tx_hash, output_index;
