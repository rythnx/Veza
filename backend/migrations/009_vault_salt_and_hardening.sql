-- Migration: 009_vault_salt_and_hardening.sql
-- Adds cryptographically random per-vault salt for zero-knowledge key vault recovery v2.

ALTER TABLE user_key_vaults ADD COLUMN IF NOT EXISTS vault_salt TEXT;
