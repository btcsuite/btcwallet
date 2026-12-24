-- name: CreateDerivedAccount :one
-- Creates the parent row for a wallet-derived account under the given scope.
-- The synchronization policy is bound verbatim as immutable account metadata;
-- recording it here deliberately performs no chain operation.
INSERT INTO accounts (
    wallet_id,
    scope_id,
    account_name,
    is_derived,
    no_chain_sync,
    account_number,
    public_key,
    master_fingerprint
)
SELECT
    ks.wallet_id,
    ks.id AS scope_id,
    sqlc.arg('account_name') AS account_name,
    TRUE AS is_derived,
    sqlc.arg('no_chain_sync') AS no_chain_sync,
    sqlc.arg('account_number') AS account_number,
    sqlc.arg('public_key') AS public_key,
    sqlc.arg('master_fingerprint') AS master_fingerprint
FROM key_scopes AS ks
WHERE ks.id = sqlc.arg('scope_id')
RETURNING id, account_number, created_at;

-- name: CreateImportedAccount :one
-- Creates a new imported xpub account under the given scope. Imported xpub
-- accounts retain their depth-three BIP44 account number as non-unique
-- derivation metadata (`is_derived = FALSE`) without advancing cursors.
-- The synchronization policy is bound verbatim as immutable account metadata;
-- recording it here deliberately performs no chain operation.
INSERT INTO accounts (
    wallet_id,
    scope_id,
    account_name,
    is_derived,
    no_chain_sync,
    account_number,
    public_key,
    master_fingerprint,
    internal_type_id,
    external_type_id
)
SELECT
    ks.wallet_id,
    ks.id AS scope_id,
    sqlc.arg('account_name') AS account_name,
    FALSE AS is_derived,
    sqlc.arg('no_chain_sync') AS no_chain_sync,
    -- Optional BIP44 account index encoded by the XPub's hardened child;
    -- NULL remains accepted by the Store for numberless imports.
    sqlc.narg('account_number') AS account_number,
    sqlc.arg('public_key') AS public_key,
    sqlc.arg('master_fingerprint') AS master_fingerprint,
    -- Optional branch types override the scope schema only for this account.
    sqlc.narg('internal_type_id') AS internal_type_id,
    sqlc.narg('external_type_id') AS external_type_id
FROM key_scopes AS ks
WHERE ks.id = sqlc.arg('scope_id')
RETURNING id, created_at;

-- name: CreateAccountSecret :exec
-- Inserts the encrypted private key material for an account.
INSERT INTO account_secrets (
    account_id,
    encrypted_private_key
) VALUES (
    $1, $2
);

-- name: GetAccountSecret :one
-- Returns account-level key material for signing. The account row is returned
-- even when no account_secrets row exists so callers can distinguish a
-- watch-only account from an absent account.
SELECT acs.encrypted_private_key
FROM accounts AS a
INNER JOIN key_scopes AS ks ON a.scope_id = ks.id
LEFT JOIN account_secrets AS acs ON a.id = acs.account_id
WHERE
    a.wallet_id = sqlc.arg('wallet_id')
    AND ks.purpose = sqlc.arg('purpose')
    AND ks.coin_type = sqlc.arg('coin_type')
    AND a.is_derived = TRUE
    AND a.account_number = sqlc.arg('account_number');

-- name: GetAccountByScopeAndName :one
-- Returns a single account by scope id and account name.
SELECT
    a.id,
    a.account_number,
    a.account_name,
    a.is_derived,
    a.no_chain_sync,
    a.created_at,
    ks.purpose,
    ks.coin_type,
    a.next_external_index AS external_key_count,
    a.next_internal_index AS internal_key_count,
    a.public_key,
    a.master_fingerprint,
    w.is_watch_only AS wallet_is_watch_only,
    -- Imported overrides take precedence; accounts without them inherit scope.
    coalesce(a.internal_type_id, ks.internal_type_id)::SMALLINT
        AS internal_type_id,
    coalesce(a.external_type_id, ks.external_type_id)::SMALLINT
        AS external_type_id
FROM accounts AS a
INNER JOIN key_scopes AS ks ON a.scope_id = ks.id
INNER JOIN wallets AS w ON a.wallet_id = w.id
WHERE a.scope_id = $1 AND a.account_name = $2;

-- name: GetAccountByScopeAndNumber :one
-- Returns a single derived account by scope id and account number.
SELECT
    a.id,
    a.account_number,
    a.account_name,
    a.is_derived,
    a.no_chain_sync,
    a.created_at,
    ks.purpose,
    ks.coin_type,
    a.next_external_index AS external_key_count,
    a.next_internal_index AS internal_key_count,
    a.public_key,
    a.master_fingerprint,
    w.is_watch_only AS wallet_is_watch_only,
    -- Imported overrides take precedence; accounts without them inherit scope.
    coalesce(a.internal_type_id, ks.internal_type_id)::SMALLINT
        AS internal_type_id,
    coalesce(a.external_type_id, ks.external_type_id)::SMALLINT
        AS external_type_id
FROM accounts AS a
INNER JOIN key_scopes AS ks ON a.scope_id = ks.id
INNER JOIN wallets AS w ON a.wallet_id = w.id
WHERE a.scope_id = $1 AND a.is_derived = TRUE AND a.account_number = $2;

-- name: GetAccountByWalletScopeAndName :one
-- Returns a single account by wallet id, scope tuple, and account name.
SELECT
    a.id,
    a.account_number,
    a.account_name,
    a.is_derived,
    a.no_chain_sync,
    a.created_at,
    ks.purpose,
    ks.coin_type,
    a.next_external_index AS external_key_count,
    a.next_internal_index AS internal_key_count,
    a.public_key,
    a.master_fingerprint,
    w.is_watch_only AS wallet_is_watch_only,
    -- Imported overrides take precedence; accounts without them inherit scope.
    coalesce(a.internal_type_id, ks.internal_type_id)::SMALLINT
        AS internal_type_id,
    coalesce(a.external_type_id, ks.external_type_id)::SMALLINT
        AS external_type_id
FROM accounts AS a
INNER JOIN key_scopes AS ks ON a.scope_id = ks.id
INNER JOIN wallets AS w ON a.wallet_id = w.id
WHERE
    ks.wallet_id = $1
    AND ks.purpose = $2
    AND ks.coin_type = $3
    AND a.account_name = $4;

-- name: GetAccountByWalletScopeAndNumber :one
-- Returns a single derived account by wallet id, scope tuple, and account number.
SELECT
    a.id,
    a.account_number,
    a.account_name,
    a.is_derived,
    a.no_chain_sync,
    a.created_at,
    ks.purpose,
    ks.coin_type,
    a.next_external_index AS external_key_count,
    a.next_internal_index AS internal_key_count,
    a.public_key,
    a.master_fingerprint,
    w.is_watch_only AS wallet_is_watch_only,
    -- Imported overrides take precedence; accounts without them inherit scope.
    coalesce(a.internal_type_id, ks.internal_type_id)::SMALLINT
        AS internal_type_id,
    coalesce(a.external_type_id, ks.external_type_id)::SMALLINT
        AS external_type_id
FROM accounts AS a
INNER JOIN key_scopes AS ks ON a.scope_id = ks.id
INNER JOIN wallets AS w ON a.wallet_id = w.id
WHERE
    ks.wallet_id = $1
    AND ks.purpose = $2
    AND ks.coin_type = $3
    AND a.is_derived = TRUE
    AND a.account_number = $4;

-- name: GetAccountPropsById :one
-- Returns full account properties by account id.
SELECT
    a.account_number,
    a.account_name,
    a.is_derived,
    a.no_chain_sync,
    a.public_key,
    a.master_fingerprint,
    a.created_at,
    ks.purpose,
    ks.coin_type,
    a.next_external_index AS external_key_count,
    a.next_internal_index AS internal_key_count,
    w.is_watch_only AS wallet_is_watch_only,
    -- Imported overrides take precedence; accounts without them inherit scope.
    coalesce(a.internal_type_id, ks.internal_type_id)::SMALLINT
        AS internal_type_id,
    coalesce(a.external_type_id, ks.external_type_id)::SMALLINT
        AS external_type_id
FROM accounts AS a
INNER JOIN key_scopes AS ks ON a.scope_id = ks.id
INNER JOIN wallets AS w ON a.wallet_id = w.id
WHERE a.id = $1
FOR UPDATE OF a;

-- name: GetAccountPropsByWalletAndId :one
-- Returns full account properties by wallet id and account id.
SELECT
    a.account_number,
    a.account_name,
    a.is_derived,
    a.no_chain_sync,
    a.public_key,
    a.master_fingerprint,
    a.created_at,
    ks.purpose,
    ks.coin_type,
    a.next_external_index AS external_key_count,
    a.next_internal_index AS internal_key_count,
    w.is_watch_only AS wallet_is_watch_only,
    -- Imported overrides take precedence; accounts without them inherit scope.
    coalesce(a.internal_type_id, ks.internal_type_id)::SMALLINT
        AS internal_type_id,
    coalesce(a.external_type_id, ks.external_type_id)::SMALLINT
        AS external_type_id
FROM accounts AS a
INNER JOIN key_scopes AS ks ON a.scope_id = ks.id
INNER JOIN wallets AS w ON a.wallet_id = w.id
WHERE a.wallet_id = $1 AND a.id = $2
FOR UPDATE OF a;

-- name: ListAccountsByScope :many
-- Lists all accounts in a scope. Accounts without BIP44 numbers appear last.
SELECT
    a.id,
    a.account_number,
    a.account_name,
    a.is_derived,
    a.no_chain_sync,
    a.created_at,
    ks.purpose,
    ks.coin_type,
    a.next_external_index AS external_key_count,
    a.next_internal_index AS internal_key_count,
    a.public_key,
    a.master_fingerprint,
    w.is_watch_only AS wallet_is_watch_only,
    -- Imported overrides take precedence; accounts without them inherit scope.
    coalesce(a.internal_type_id, ks.internal_type_id)::SMALLINT
        AS internal_type_id,
    coalesce(a.external_type_id, ks.external_type_id)::SMALLINT
        AS external_type_id
FROM accounts AS a
INNER JOIN key_scopes AS ks ON a.scope_id = ks.id
INNER JOIN wallets AS w ON a.wallet_id = w.id
WHERE a.scope_id = $1
ORDER BY a.account_number NULLS LAST, a.account_name;

-- name: ListAccountsByWallet :many
-- Lists all accounts for a wallet in list order. Callers apply any list
-- filters in memory.
SELECT
    a.id,
    a.account_number,
    a.account_name,
    a.is_derived,
    a.no_chain_sync,
    a.created_at,
    ks.purpose,
    ks.coin_type,
    a.next_external_index AS external_key_count,
    a.next_internal_index AS internal_key_count,
    a.public_key,
    a.master_fingerprint,
    w.is_watch_only AS wallet_is_watch_only,
    -- Imported overrides take precedence; accounts without them inherit scope.
    coalesce(a.internal_type_id, ks.internal_type_id)::SMALLINT
        AS internal_type_id,
    coalesce(a.external_type_id, ks.external_type_id)::SMALLINT
        AS external_type_id
FROM accounts AS a
INNER JOIN key_scopes AS ks ON a.scope_id = ks.id
INNER JOIN wallets AS w ON a.wallet_id = w.id
WHERE ks.wallet_id = sqlc.arg('wallet_id')
ORDER BY a.account_number NULLS LAST, a.account_name;

-- name: UpdateAccountNameByWalletScopeAndNumber :execrows
-- Renames a derived account identified by wallet id, scope tuple, and number.
UPDATE accounts
SET account_name = sqlc.arg(new_name)
WHERE
    scope_id IN (
        SELECT key_scopes.id
        FROM key_scopes
        WHERE
            key_scopes.wallet_id = sqlc.arg('wallet_id')
            AND key_scopes.purpose = sqlc.arg('purpose')
            AND key_scopes.coin_type = sqlc.arg('coin_type')
    )
    AND is_derived = TRUE
    AND account_number = sqlc.arg('account_number');

-- name: UpdateAccountNameByWalletScopeAndName :execrows
-- Renames an account identified by wallet id, scope tuple, and current name.
UPDATE accounts
SET account_name = sqlc.arg(new_name)
WHERE
    scope_id IN (
        SELECT key_scopes.id
        FROM key_scopes
        WHERE
            key_scopes.wallet_id = sqlc.arg('wallet_id')
            AND key_scopes.purpose = sqlc.arg('purpose')
            AND key_scopes.coin_type = sqlc.arg('coin_type')
    )
    AND account_name = sqlc.arg(old_name);

-- name: GetAndIncrementNextExternalIndex :one
-- Atomically gets the next external address index and increments the counter.
-- Returns the current index value (before incrementing) for the address derivation.
UPDATE accounts
SET next_external_index = next_external_index + 1
WHERE id = $1
RETURNING (next_external_index - 1)::BIGINT AS address_index;

-- name: GetAndIncrementNextInternalIndex :one
-- Atomically gets the next internal/change address index and increments the counter.
-- Returns the current index value (before incrementing) for the address derivation.
UPDATE accounts
SET next_internal_index = next_internal_index + 1
WHERE id = $1
RETURNING (next_internal_index - 1)::BIGINT AS address_index;

-- name: LockAccountForAllocation :exec
-- Takes the same row lock as GetAndIncrementNext*Index without advancing the
-- next_external_index/next_internal_index derivation counters, so no child
-- address index is used up. A caller can then inspect the account's children
-- while concurrent allocations on that account wait for its transaction.
SELECT id
FROM accounts
WHERE id = $1
FOR UPDATE;

-- name: AdvanceNextExternalIndex :exec
-- Advances the external branch's next index to the supplied value during
-- recovery horizon extension. The GREATEST guard keeps the counter monotonic
-- so a slower concurrent writer cannot regress it below an already-recorded
-- index.
UPDATE accounts
SET
    next_external_index = greatest(
        next_external_index, sqlc.arg('next_index')
    )
WHERE id = sqlc.arg('id');

-- name: AdvanceNextInternalIndex :exec
-- Advances the internal/change branch's next index to the supplied value
-- during recovery horizon extension. The GREATEST guard keeps the counter
-- monotonic so a slower concurrent writer cannot regress it below an
-- already-recorded index.
UPDATE accounts
SET
    next_internal_index = greatest(
        next_internal_index, sqlc.arg('next_index')
    )
WHERE id = sqlc.arg('id');
-- name: GetWalletForAccountCreation :one
-- Serializes account admission across all scopes of a wallet. NO KEY UPDATE
-- permits foreign-key checks while holding the lock until the write completes.
SELECT is_watch_only
FROM wallets
WHERE id = $1
FOR NO KEY UPDATE;
