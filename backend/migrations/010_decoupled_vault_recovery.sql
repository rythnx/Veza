-- Migration: 010_decoupled_vault_recovery.sql
-- Decouples account authentication from cryptographic key vault encryption (V3 Vault Architecture).
-- Adds storage for password-wrapped and recovery-key-wrapped Vault Encryption Keys (VEK).

BEGIN;

ALTER TABLE user_key_vaults ADD COLUMN IF NOT EXISTS password_wrapped_vek TEXT;
ALTER TABLE user_key_vaults ADD COLUMN IF NOT EXISTS password_wrap_nonce TEXT;
ALTER TABLE user_key_vaults ADD COLUMN IF NOT EXISTS recovery_wrapped_vek TEXT;
ALTER TABLE user_key_vaults ADD COLUMN IF NOT EXISTS recovery_wrap_nonce TEXT;
ALTER TABLE user_key_vaults ADD COLUMN IF NOT EXISTS recovery_salt TEXT;

COMMIT;
