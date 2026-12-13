-- Migration 017: L-06 Full Account Erasure & Data Retention Pipeline
-- Introduces explicit account lifecycle status, durable account deletion outbox,
-- and non-PII deletion audit log.

BEGIN;

-- 1. Add account lifecycle status to users
ALTER TABLE users ADD COLUMN IF NOT EXISTS account_status TEXT NOT NULL DEFAULT 'active'
    CHECK (account_status IN ('active', 'deletion_requested', 'deletion_processing', 'deletion_completed', 'deletion_failed'));

ALTER TABLE users ADD COLUMN IF NOT EXISTS deletion_requested_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_users_account_status ON users(account_status);

-- 2. Durable Account Deletion Outbox Table
CREATE TABLE IF NOT EXISTS account_deletion_jobs (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'in_progress', 'completed', 'failed')),
    attempt_count INT NOT NULL DEFAULT 0,
    max_attempts  INT NOT NULL DEFAULT 5,
    last_error    TEXT,
    next_retry_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_until  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_account_deletion_jobs_queue
    ON account_deletion_jobs(status, next_retry_at, locked_until)
    WHERE status IN ('pending', 'in_progress');

-- 3. Non-PII Account Deletion Audit Log (retains only hashed user ID and lifecycle events)
CREATE TABLE IF NOT EXISTS account_deletion_audit (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    operation_id UUID NOT NULL,
    user_id_hash TEXT NOT NULL,
    event        TEXT NOT NULL,
    details      TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_account_deletion_audit_op ON account_deletion_audit(operation_id);

COMMIT;
