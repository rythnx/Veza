-- Single-use server-verified download grants for view-once media attachments.
-- Ensures view-once files cannot be downloaded freely via bare GET requests
-- and grants can only be redeemed once by the claiming recipient before expiry.

ALTER TABLE files
    ADD COLUMN IF NOT EXISTS view_once_grant_hash TEXT,
    ADD COLUMN IF NOT EXISTS view_once_grant_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS view_once_grant_used_at TIMESTAMPTZ;
