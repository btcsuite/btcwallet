-- Migration note: Intentionally NOT idempotent (no "IF NOT EXISTS").
-- This ensures migration tracking stays accurate and fails loudly if run twice.

-- Optimization for exact label lookups. Most rows carry the empty default
-- label, so the partial predicate keeps them out of the index. Queries must
-- repeat `tx_label != ''` literally for the planner to match this index.
CREATE INDEX idx_transactions_by_label
ON transactions (wallet_id, tx_label)
WHERE tx_label != '';
