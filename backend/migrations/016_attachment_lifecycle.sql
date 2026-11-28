-- Migration 016: Attachment Lifecycle Management & Reference Tracking (Finding M-13)
-- Introduces message_attachments junction table for reference counting and shared media tracking,
-- adds status tracking to files table, and hardens storage_cleanup_jobs for message attachment cleanup.

BEGIN;

-- 1. message_attachments Junction Table
CREATE TABLE IF NOT EXISTS message_attachments (
    message_id      UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    file_id         UUID NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (message_id, file_id)
);

CREATE INDEX IF NOT EXISTS idx_msg_attachments_file ON message_attachments(file_id);
CREATE INDEX IF NOT EXISTS idx_msg_attachments_msg  ON message_attachments(message_id);

-- 2. File Status Tracking
ALTER TABLE files ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';
CREATE INDEX IF NOT EXISTS idx_files_status ON files(status);

-- 3. Storage Cleanup Job Index for File and Status
CREATE INDEX IF NOT EXISTS idx_storage_cleanup_file_status ON storage_cleanup_jobs(file_id, status);

COMMIT;
