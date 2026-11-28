-- Migration: 002_e2ee_support.sql
-- Enables End-to-End Encryption (E2EE) support.
-- Adds Prekey Bundles (X3DH) and Ciphertext columns to messages.

BEGIN;

-- ─── User Prekey Bundles ──────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS user_keys (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id               UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE UNIQUE,
    identity_public_key   TEXT NOT NULL,
    signed_prekey_public  TEXT NOT NULL,
    signed_prekey_sig     TEXT NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_user_keys_user ON user_keys(user_id);

-- ─── One-Time Prekeys ─────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS one_time_prekeys (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_id      INT NOT NULL,
    public_key  TEXT NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_otpk_user_consumed ON one_time_prekeys(user_id, consumed_at);

-- ─── E2EE Columns in Messages ─────────────────────────────────────────────────

-- Make body nullable so encrypted messages don't store plaintext
ALTER TABLE messages ALTER COLUMN body DROP NOT NULL;
ALTER TABLE messages DROP CONSTRAINT IF EXISTS messages_body_check;

-- Add ciphertext payload columns
ALTER TABLE messages ADD COLUMN IF NOT EXISTS is_encrypted   BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS ciphertext     TEXT;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS ephemeral_key  TEXT;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS nonce          TEXT;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS recipient_id   UUID REFERENCES users(id) ON DELETE SET NULL;

-- Fast index for unread message counts and MarkRead updates
CREATE INDEX IF NOT EXISTS idx_messages_unread ON messages(conversation_id, sender_id) WHERE read_at IS NULL;

COMMIT;
