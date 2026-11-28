-- Migration 018: Add updated_at column to email_outbox for crash-recovery lease tracking
-- Fixes runtime SQL error in OutboxService.claimNextJob (email/outbox.go) on fresh databases.

BEGIN;

ALTER TABLE email_outbox ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

COMMIT;
