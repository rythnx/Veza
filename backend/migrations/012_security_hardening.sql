-- ─── 012_security_hardening.sql ──────────────────────────────────────────────
-- VEZA Phase 3 Security Remediation & Hardening
-- Non-destructive additions:
-- 1. Schema migration tracking table (F-03)
-- 2. Account-based login rate limiting table (F-07)
-- 3. Durable storage cleanup outbox table for avatar lifecycle (F-08)

-- 1. Schema Migrations Tracking Table (F-03)
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     VARCHAR(64) PRIMARY KEY,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    checksum    VARCHAR(64) NOT NULL
);

-- 2. Account-Based Login Rate Limiting Table (F-07)
CREATE TABLE IF NOT EXISTS login_attempts (
    account_key      VARCHAR(255) PRIMARY KEY, -- SHA-256 hash or normalized email identifier
    failed_attempts  INT NOT NULL DEFAULT 0,
    last_failed_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_until     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_login_attempts_locked
    ON login_attempts(account_key, locked_until)
    WHERE locked_until IS NOT NULL;

-- 3. Durable Storage Cleanup Outbox Table (F-08)
CREATE TABLE IF NOT EXISTS storage_cleanup_jobs (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_id       UUID NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    drive_file_id VARCHAR(255) NOT NULL,
    status        VARCHAR(32) NOT NULL DEFAULT 'pending', -- 'pending' | 'in_progress' | 'completed' | 'failed'
    attempt_count INT NOT NULL DEFAULT 0,
    max_attempts  INT NOT NULL DEFAULT 5,
    last_error    TEXT,
    next_retry_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_storage_cleanup_pending
    ON storage_cleanup_jobs(status, next_retry_at)
    WHERE status IN ('pending', 'failed');
