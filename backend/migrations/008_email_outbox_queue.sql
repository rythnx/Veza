-- Migration 008: Persistent Email Outbox Queue for Reliable Asynchronous Delivery
-- Enables instant HTTP response for signup/resend/forgot-password while guaranteeing
-- delivery survives backend restarts with exponential backoff retries.
-- OTPs are encrypted at rest using server secret (strictly zero plaintext in database).

CREATE TABLE IF NOT EXISTS email_outbox (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL,
    display_name VARCHAR(100) NOT NULL DEFAULT '',
    purpose VARCHAR(50) NOT NULL,
    encrypted_otp BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'queued',
    attempt_count INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 3,
    next_retry_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at TIMESTAMPTZ
);

-- Index for high-throughput FOR UPDATE SKIP LOCKED job claiming
CREATE INDEX IF NOT EXISTS idx_email_outbox_queue 
ON email_outbox (status, next_retry_at, created_at) 
WHERE status IN ('queued', 'failed');

-- Index for auditing recent user delivery jobs
CREATE INDEX IF NOT EXISTS idx_email_outbox_user_purpose 
ON email_outbox (user_id, purpose, created_at DESC);
