-- ─── 011_google_drive_storage.sql ─────────────────────────────────────────────
-- VEZA — Google Drive Cloud Storage Migration Schema
-- Replaces GitHub private repository storage with Google Drive.

-- 1. User Storage Mappings
-- Maps each user to an isolated cryptographically random storage ID and cached Drive folder IDs.
CREATE TABLE IF NOT EXISTS user_storage_mappings (
    user_id                 UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    storage_id              TEXT NOT NULL UNIQUE,
    root_folder_id          TEXT,
    profile_folder_id       TEXT,
    attachments_folder_id   TEXT,
    generated_folder_id     TEXT,
    chat_archives_folder_id TEXT,
    user_data_folder_id     TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_user_storage_id ON user_storage_mappings(storage_id);

-- 2. System Root & Shared Folders
CREATE TABLE IF NOT EXISTS storage_system_folders (
    folder_key              TEXT PRIMARY KEY, -- 'root', 'users', 'system'
    drive_folder_id         TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. Extend Files table for Google Drive Object Storage
ALTER TABLE files ALTER COLUMN github_path DROP NOT NULL;
ALTER TABLE files ADD COLUMN IF NOT EXISTS provider          TEXT NOT NULL DEFAULT 'gdrive';
ALTER TABLE files ADD COLUMN IF NOT EXISTS drive_file_id     TEXT;
ALTER TABLE files ADD COLUMN IF NOT EXISTS drive_folder_id   TEXT;
ALTER TABLE files ADD COLUMN IF NOT EXISTS internal_filename TEXT;
ALTER TABLE files ADD COLUMN IF NOT EXISTS checksum          TEXT;
ALTER TABLE files ADD COLUMN IF NOT EXISTS storage_category  TEXT NOT NULL DEFAULT 'attachments';
ALTER TABLE files ADD COLUMN IF NOT EXISTS updated_at        TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE files ADD COLUMN IF NOT EXISTS migration_status   TEXT NOT NULL DEFAULT 'completed';

CREATE INDEX IF NOT EXISTS idx_files_drive_file_id ON files(drive_file_id);
CREATE INDEX IF NOT EXISTS idx_files_provider_status ON files(provider, migration_status);
CREATE INDEX IF NOT EXISTS idx_files_owner_category ON files(owner_id, storage_category);
