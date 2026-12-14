-- Migration note: Intentionally NOT idempotent (no "IF EXISTS").
-- This ensures migration tracking stays accurate and fails loudly if run twice.

-- Drop the unused outputs_to_watch view now that ListOutputsToWatch and
-- LoadWatchSet inline watch-credit eligibility directly.
DROP VIEW outputs_to_watch;
