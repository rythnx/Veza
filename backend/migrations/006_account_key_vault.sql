-- Migration: 006_account_key_vault.sql
-- Enables account-linked client-encrypted key vault recovery and multi-device session management.

BEGIN;

CREATE TABLE IF NOT EXISTS user_key_vaults (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE UNIQUE,
    vault_ciphertext TEXT NOT NULL,
    vault_nonce      TEXT NOT NULL,
    vault_version    INT NOT NULL DEFAULT 1,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_user_key_vaults_user ON user_key_vaults(user_id);

-- Enhance sessions with device tracking for multi-device management
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS device_name TEXT NOT NULL DEFAULT 'Web Browser';
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_agent TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ip_address TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_active_at TIMESTAMPTZ NOT NULL DEFAULT now();

COMMIT;
