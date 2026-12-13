-- Migration: 003_identity_signing_key.sql
-- Adds dedicated Ed25519 identity signing key for prekey signature authentication.

BEGIN;

ALTER TABLE user_keys ADD COLUMN IF NOT EXISTS identity_signing_key TEXT;

COMMIT;
