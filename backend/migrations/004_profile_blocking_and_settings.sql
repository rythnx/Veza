-- Migration 004: Profile additions (birthday), blocked users table, and persistent user settings

BEGIN;

-- Add birthday column to users table
ALTER TABLE users ADD COLUMN IF NOT EXISTS birthday TEXT NOT NULL DEFAULT '';

-- Table: blocked_users
CREATE TABLE IF NOT EXISTS blocked_users (
    blocker_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blocked_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (blocker_id, blocked_id)
);

CREATE INDEX IF NOT EXISTS idx_blocked_users_blocker ON blocked_users(blocker_id);
CREATE INDEX IF NOT EXISTS idx_blocked_users_blocked ON blocked_users(blocked_id);

-- Table: user_settings
CREATE TABLE IF NOT EXISTS user_settings (
    user_id                     UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    theme                       TEXT NOT NULL DEFAULT 'dark',
    accent_color                TEXT NOT NULL DEFAULT 'champagne',
    chat_background             TEXT NOT NULL DEFAULT 'default',
    message_style               TEXT NOT NULL DEFAULT 'rounded',
    font_size                   TEXT NOT NULL DEFAULT 'medium',
    chat_width                  TEXT NOT NULL DEFAULT 'medium',
    chat_animations             BOOLEAN NOT NULL DEFAULT TRUE,
    read_receipts               BOOLEAN NOT NULL DEFAULT TRUE,
    typing_indicator            BOOLEAN NOT NULL DEFAULT TRUE,
    link_preview                BOOLEAN NOT NULL DEFAULT TRUE,
    last_seen_visibility        TEXT NOT NULL DEFAULT 'everyone',
    profile_photo_visibility    TEXT NOT NULL DEFAULT 'everyone',
    bio_visibility              TEXT NOT NULL DEFAULT 'everyone',
    auto_download_photos        TEXT NOT NULL DEFAULT 'wifi',
    auto_download_videos        TEXT NOT NULL DEFAULT 'wifi',
    auto_download_documents     TEXT NOT NULL DEFAULT 'wifi',
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMIT;
