-- name: AcquireUtxoLease :one
-- Acquires or renews a lease for an outpoint and returns the resulting
-- expiration time.
--
-- How:
-- - Resolves the outpoint to a current UTXO row and writes the lease in the
--   same statement.
-- - Rechecks that the outpoint is still unspent and its parent transaction is
--   still in `pending` or `published` status at write time.
-- - Uses one `INSERT .. ON CONFLICT DO UPDATE` statement so creation, renewal,
--   and expired-lease takeover all happen atomically.
-- Lease semantics:
-- - If the UTXO has no lease row, insert a new lease.
-- - If the UTXO has an expired lease, steal it.
-- - If the UTXO has an active lease with the same lock_id, renew it. A lease
--   without expiry stays without expiry.
-- - If the UTXO has an active lease with a different lock_id, return no
--   rows (caller should treat this as "already leased").
--
-- NOTE: expires_at is stored as a UTC-normalized TIMESTAMP, or NULL for a
-- lease without expiry. Callers should pass UTC values for both expires_at and
-- now_utc.
-- Performance:
-- - Locks the target credit row to coordinate concurrent lease writers.
INSERT INTO utxo_leases (
    wallet_id,
    utxo_id,
    lock_id,
    expires_at
)
SELECT
    sqlc.arg('wallet_id') AS wallet_id,
    u.id AS utxo_id,
    sqlc.arg('lock_id') AS lock_id,
    sqlc.narg('expires_at')::TIMESTAMP AS expires_at
FROM transactions AS t
INNER JOIN utxos AS u ON t.id = u.tx_id
WHERE
    t.wallet_id = sqlc.arg('wallet_id')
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
    )
FOR UPDATE OF u
ON CONFLICT (utxo_id) DO UPDATE
    SET
        lock_id = excluded.lock_id,
        -- A same-owner renewal keeps a lease without expiry. A NULL row can
        -- only reach this update through the lock_id match below.
        expires_at = CASE
            WHEN utxo_leases.expires_at IS NULL THEN NULL
            ELSE excluded.expires_at
        END
    WHERE
    utxo_leases.wallet_id = excluded.wallet_id
    AND (
        utxo_leases.expires_at <= sqlc.arg('now_utc')::TIMESTAMP
        OR utxo_leases.lock_id = excluded.lock_id
    )
RETURNING expires_at;

-- name: ReleaseUtxoLease :execrows
-- Releases a lease for a UTXO ID if the lock_id matches.
--
-- How:
-- - Deletes by wallet, utxo ID, and lock ID so one caller cannot release
--   another caller's active lease accidentally.
-- Performance:
-- - Targets at most one row through the unique lease key.
DELETE FROM utxo_leases
WHERE
    utxo_leases.wallet_id = $1
    AND utxo_leases.utxo_id = $2
    AND utxo_leases.lock_id = $3;

-- name: GetActiveUtxoLeaseLockID :one
-- Returns the lock ID for the current active lease on a UTXO ID.
--
-- How:
-- - Reads only non-expired lease rows so callers can distinguish an active
--   lock-ID mismatch from an already-unlocked output.
-- Performance:
-- - Targets at most one row through the unique lease key.
SELECT lock_id
FROM utxo_leases
WHERE
    wallet_id = $1
    AND utxo_id = $2
    AND (expires_at IS NULL OR expires_at > sqlc.arg('now_utc')::TIMESTAMP);

-- name: ListActiveUtxoLeases :many
-- Lists all currently active leases for a wallet.
--
-- How:
-- - Starts from utxo_leases, then joins utxos and transactions so the result
--   can be returned as network outpoints.
-- - Filters out expired rows using the caller-supplied UTC timestamp. A NULL
--   expiration never expires.
-- - Restricts the result to outputs that are still unspent and whose parent
--   transaction is still in `pending` or `published` status.
-- Performance:
-- - Restricts first by wallet and expiration, then joins only the surviving
--   lease rows back to utxos/transactions.
SELECT
    t.tx_hash,
    u.output_index,
    l.lock_id,
    l.expires_at
FROM utxo_leases AS l
INNER JOIN utxos AS u ON l.utxo_id = u.id
INNER JOIN transactions AS t ON u.tx_id = t.id
WHERE
    l.wallet_id = $1
    AND (l.expires_at IS NULL OR l.expires_at > sqlc.arg('now_utc')::TIMESTAMP)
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
ORDER BY l.expires_at IS NULL, l.expires_at;

-- name: DeleteExpiredUtxoLeases :execrows
-- Deletes all expired lease rows for a wallet.
--
-- How:
-- - Removes only rows whose expiration has passed, leaving active leases
--   untouched.
-- - Uses the caller-supplied UTC timestamp so lease lifetime semantics do not
--   depend on database session timezone settings.
-- Performance:
-- - Uses the expiration predicate together with wallet scoping to bound the
--   cleanup pass.
DELETE FROM utxo_leases
WHERE
    wallet_id = $1
    AND expires_at <= sqlc.arg('now_utc')::TIMESTAMP;

-- name: DeleteUtxoLeasesSpentByConfirmedTx :execrows
-- Deletes the leases on outputs spent by one confirmed transaction.
--
-- How:
-- - Materializes the confirmed spender row, then its wallet-owned spent UTXO
--   IDs before deleting leases; unconfirmed spends delete nothing.
-- - Applies to timed leases and leases without expiry alike.
-- Performance:
-- - Forces `uidx_transactions_hash` even under a cached empty-table generic
--   plan and materializes `spent_utxos` so post-ANALYZE lease growth does not
--   re-execute the input/parent joins per lease.
WITH spender AS MATERIALIZED (
    -- A closed hash range with matching ORDER BY and LIMIT 1 keeps the
    -- (wallet_id, tx_hash) sort pathkey so uidx_transactions_hash wins even
    -- on empty tables and keeps post-ANALYZE estimates at one spender row.
    SELECT s.id
    FROM transactions AS s
    WHERE
        s.wallet_id = sqlc.arg('wallet_id')
        AND s.tx_hash >= sqlc.arg('tx_hash')
        AND s.tx_hash <= sqlc.arg('tx_hash')
        AND s.block_height IS NOT NULL
    ORDER BY s.wallet_id, s.tx_hash
    LIMIT 1
),

spent_utxos AS MATERIALIZED (
    -- Materialization evaluates these joins once across active leases, while
    -- explicit wallet_id predicates keep parent lookups on
    -- uidx_transactions_hash.
    SELECT u.id
    FROM spender AS t
    INNER JOIN tx_inputs AS claim
        ON claim.wallet_id = sqlc.arg('wallet_id') AND t.id = claim.tx_id
    INNER JOIN transactions AS parent
        ON parent.wallet_id = sqlc.arg('wallet_id') AND claim.prev_tx_hash = parent.tx_hash
    INNER JOIN utxos AS u
        ON parent.id = u.tx_id AND claim.prev_output_index = u.output_index
)

DELETE FROM utxo_leases
WHERE
    utxo_leases.wallet_id = sqlc.arg('wallet_id')
    AND utxo_leases.utxo_id IN (SELECT id FROM spent_utxos);
