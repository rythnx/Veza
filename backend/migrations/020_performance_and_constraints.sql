-- Migration 020: Performance Indexes & Storage Semantics Reconciliation
-- Adds partial and composite indexes matching hot query access paths
-- and ensures pending Google Drive migration rows are not falsely marked completed.

BEGIN;

CREATE INDEX IF NOT EXISTS idx_messages_conv_created_id
    ON messages(conversation_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_users_avatar_file_id
    ON users(avatar_file_id) WHERE avatar_file_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_conversations_avatar_file_id
    ON conversations(avatar_file_id) WHERE avatar_file_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_pinned_messages_message_id
    ON pinned_messages(message_id);

CREATE INDEX IF NOT EXISTS idx_deleted_messages_message_id
    ON deleted_messages_for_user(message_id);

UPDATE files
SET migration_status = 'pending'
WHERE provider = 'gdrive'
  AND (drive_file_id IS NULL OR drive_file_id = '')
  AND migration_status = 'completed';

ALTER TABLE files ALTER COLUMN migration_status SET DEFAULT 'pending';
ALTER TABLE files DROP CONSTRAINT IF EXISTS check_files_migration_status;
ALTER TABLE files DROP CONSTRAINT IF EXISTS chk_files_migration_status;
ALTER TABLE files ADD CONSTRAINT chk_files_migration_status
    CHECK (migration_status IN ('pending', 'source_verified', 'in_progress', 'completed', 'failed', 'manual_review'));

COMMIT;
