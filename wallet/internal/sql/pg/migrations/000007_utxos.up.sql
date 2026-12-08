-- Migration note: Intentionally NOT idempotent (no "IF NOT EXISTS").
-- This ensures migration tracking stays accurate and fails loudly if run twice.

-- UTXOs table stores wallet-owned credits (spent and unspent).
CREATE TABLE utxos (
    -- DB ID of the UTXO, primary key.
    id BIGSERIAL PRIMARY KEY,

    -- Creation outpoint (tx_id + output_index).
    tx_id BIGINT NOT NULL,
    output_index INTEGER NOT NULL CHECK (output_index >= 0),

    -- Output amount in satoshis.
    amount BIGINT NOT NULL CHECK (amount >= 0),

    -- Reference to the address record that owns the output.
    --
    -- Address rows expose wallet_id directly, so wallet ownership can be
    -- enforced by trigger without an account join.
    address_id BIGINT NOT NULL REFERENCES addresses (id) ON DELETE RESTRICT,

    -- The creating transaction anchors the outpoint to one wallet-scoped
    -- transaction history.
    CONSTRAINT fkey_utxos_tx FOREIGN KEY (tx_id)
    REFERENCES transactions (id) ON DELETE RESTRICT,

    -- Each wallet-local transaction records a given network outpoint at most
    -- once, which keeps credit insertion idempotent and lets outpoint lookups
    -- resolve to one row.
    CONSTRAINT uidx_utxos_outpoint UNIQUE (tx_id, output_index)
);

-- Cover credit amounts without persisting a second owner for input claims.
CREATE INDEX idx_utxos_amount ON utxos (tx_id, amount, output_index);

-- Optimization for listing all UTXOs for an address (including spent).
CREATE INDEX idx_utxos_by_address ON utxos (address_id);

-- Optimization for listing all outputs of a transaction.
CREATE INDEX idx_utxos_by_tx ON utxos (tx_id);

CREATE FUNCTION assert_utxo_wallet_consistency() RETURNS TRIGGER AS $$
DECLARE
    creating_wallet_id BIGINT;
    address_wallet_id BIGINT;
BEGIN
    SELECT t.wallet_id INTO creating_wallet_id
    FROM transactions AS t
    WHERE t.id = NEW.tx_id;

    SELECT a.wallet_id INTO address_wallet_id
    FROM addresses AS a
    WHERE a.id = NEW.address_id;

    IF creating_wallet_id IS NOT NULL
        AND address_wallet_id IS NOT NULL
        AND creating_wallet_id != address_wallet_id THEN
        RAISE EXCEPTION 'utxo creating tx wallet and address wallet must match';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_assert_utxo_wallet_consistency_insert
BEFORE INSERT ON utxos
FOR EACH ROW
EXECUTE FUNCTION assert_utxo_wallet_consistency();

CREATE TRIGGER trg_assert_utxo_wallet_consistency_update
BEFORE UPDATE OF tx_id, address_id ON utxos
FOR EACH ROW
EXECUTE FUNCTION assert_utxo_wallet_consistency();

-- Share normalized spend eligibility between recovery and the combined read.
-- Keep leases, accountless imports and credits claimed only by unconfirmed
-- spenders. Funding and its known unconfirmed ancestry must be eligible.
CREATE VIEW outputs_to_watch AS
SELECT
    t.wallet_id,
    t.tx_hash,
    u.output_index,
    t.raw_tx
FROM utxos AS u
INNER JOIN transactions AS t ON u.tx_id = t.id
LEFT JOIN derived_addresses AS da ON u.address_id = da.address_id
LEFT JOIN accounts AS acc ON da.account_id = acc.id
WHERE
    (acc.id IS NULL OR NOT acc.no_chain_sync)
    AND EXISTS (
        SELECT 1 FROM eligible_transactions AS eligible
        WHERE eligible.wallet_id = t.wallet_id AND eligible.id = t.id
    )
    -- Recovery still watches unconfirmed-spent credits; a current block ends it.
    AND NOT EXISTS (
        SELECT 1 FROM tx_inputs AS claim
        INNER JOIN transactions AS spender ON claim.wallet_id = spender.wallet_id AND claim.tx_id = spender.id
        WHERE
            claim.wallet_id = t.wallet_id AND claim.prev_tx_hash = t.tx_hash
            AND claim.prev_output_index = u.output_index AND spender.block_height IS NOT NULL
    );

-- Address balances count published, eligible and unclaimed credits
-- outside conflicting transaction branches (see ADR 0018).
CREATE VIEW eligible_address_credits AS
SELECT
    t.wallet_id,
    u.address_id,
    u.amount
FROM utxos AS u
INNER JOIN transactions AS t ON u.tx_id = t.id
WHERE
    t.tx_status = 1
    AND (
        t.block_height IS NOT NULL
        OR EXISTS (
            SELECT 1 FROM eligible_transactions AS eligible
            WHERE eligible.wallet_id = t.wallet_id AND eligible.id = t.id
        )
    )
    -- All eligible claimants reserve the credit, even without prior ownership.
    AND NOT EXISTS (
        SELECT 1 FROM tx_inputs AS claim
        INNER JOIN eligible_transactions AS claimant
            ON
                claim.wallet_id = claimant.wallet_id
                AND claim.tx_id = claimant.id
        WHERE
            claim.wallet_id = t.wallet_id
            AND claim.prev_tx_hash = t.tx_hash
            AND claim.prev_output_index = u.output_index
    )
    AND NOT (
        t.block_height IS NULL
        AND EXISTS (
            -- The funding predicate already establishes the creator's eligibility.
            SELECT 1 FROM unconfirmed_conflict_candidates AS affected
            WHERE affected.wallet_id = t.wallet_id AND affected.id = t.id
        )
    );

-- Keep usage derived from recorded outputs (ADR 0011) and read effective
-- custody from the same joins for point lookups and detailed address pages.
CREATE VIEW address_metadata AS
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
    a.wallet_id,
    (s.encrypted_script IS NOT NULL)::BOOLEAN AS has_script,
    (used.address_id IS NOT NULL)::BOOLEAN AS is_used,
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
LEFT JOIN LATERAL (
    -- A bounded index probe also serves a page of address IDs.
    SELECT u.address_id
    FROM utxos AS u
    WHERE u.address_id = a.id
    ORDER BY u.address_id
    LIMIT 1
) AS used ON TRUE;
