-- Migration 015: Group Messaging Extensions and Discover/Explore System
-- Extends conversations, adds group metadata and membership management,
-- adds user discoverability preferences, interests, hidden recommendations, and user reports.

BEGIN;

-- ─── 1. Conversations: Group Metadata & Public Discovery ───────────────────────

ALTER TABLE conversations ADD COLUMN IF NOT EXISTS description   TEXT NOT NULL DEFAULT '';
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS avatar_file_id UUID REFERENCES files(id) ON DELETE SET NULL;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS is_public     BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS member_limit  INT NOT NULL DEFAULT 200;

CREATE INDEX IF NOT EXISTS idx_conversations_public ON conversations(is_public) WHERE is_public = TRUE;
CREATE INDEX IF NOT EXISTS idx_conversations_is_group ON conversations(is_group);

-- ─── 2. Users: Discoverability & Interest Tags ─────────────────────────────────

ALTER TABLE users ADD COLUMN IF NOT EXISTS is_discoverable BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS interests       TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_users_discoverable ON users(is_discoverable) WHERE is_discoverable = TRUE;

-- ─── 3. Hidden Recommendations ────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS hidden_recommendations (
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_user_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, target_user_id)
);

CREATE INDEX IF NOT EXISTS idx_hidden_rec_user ON hidden_recommendations(user_id);

-- ─── 4. User & Group Reports ──────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS user_reports (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reporter_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    reported_user_id        UUID REFERENCES users(id) ON DELETE CASCADE,
    reported_conversation_id UUID REFERENCES conversations(id) ON DELETE CASCADE,
    reason                  TEXT NOT NULL CHECK (reason <> ''),
    details                 TEXT NOT NULL DEFAULT '',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_reports_reporter ON user_reports(reporter_id);
CREATE INDEX IF NOT EXISTS idx_reports_target_user ON user_reports(reported_user_id) WHERE reported_user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_reports_target_conv ON user_reports(reported_conversation_id) WHERE reported_conversation_id IS NOT NULL;

COMMIT;
