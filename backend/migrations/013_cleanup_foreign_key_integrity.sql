-- ─── 013_cleanup_foreign_key_integrity.sql ───────────────────────────────────
-- VEZA — Storage Cleanup Foreign Key Hardening
-- Prevents cascade-deletion of outstanding cleanup jobs when a file record is deleted.

ALTER TABLE storage_cleanup_jobs ALTER COLUMN file_id DROP NOT NULL;
ALTER TABLE storage_cleanup_jobs DROP CONSTRAINT IF EXISTS storage_cleanup_jobs_file_id_fkey;
ALTER TABLE storage_cleanup_jobs ADD CONSTRAINT storage_cleanup_jobs_file_id_fkey
    FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE SET NULL;
