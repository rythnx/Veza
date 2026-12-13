-- Migration: 005_v1_1_feature_expansion.sql
-- VEZA v1.1.0 Feature Expansion:
-- Message actions (reply, forward, reactions, edit, delete, pin),
-- Disappearing messages, View Once media, Chat folders & Archive,
-- and Group conversation foundations.

BEGIN;

-- ─── 1. Conversations: Groups, Settings & Disappearing Messages ─────────────────

ALTER TABLE conversations ADD COLUMN IF NOT EXISTS is_group               BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS title                  TEXT NOT NULL DEFAULT '';
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS creator_id             UUID REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS disappearing_duration  INT NOT NULL DEFAULT 0; -- seconds (0 = disabled)

-- Allow participant_a and participant_b to be nullable for group conversations
ALTER TABLE conversations ALTER COLUMN participant_a DROP NOT NULL;
ALTER TABLE conversations ALTER COLUMN participant_b DROP NOT NULL;
ALTER TABLE conversations DROP CONSTRAINT IF EXISTS chk_different_participants;
ALTER TABLE conversations DROP CONSTRAINT IF EXISTS chk_conversation_participants;
ALTER TABLE conversations ADD CONSTRAINT chk_conversation_participants
    CHECK (is_group = TRUE OR (participant_a IS NOT NULL AND participant_b IS NOT NULL AND participant_a <> participant_b));

-- Table: conversation_participants (for group chats & multi-user memberships)
CREATE TABLE IF NOT EXISTS conversation_participants (
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role            TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
    joined_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (conversation_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_conv_part_user ON conversation_participants(user_id);
CREATE INDEX IF NOT EXISTS idx_conv_part_conv ON conversation_participants(conversation_id);

-- ─── 2. Messages: Extended Metadata & Actions ──────────────────────────────────

ALTER TABLE messages ADD COLUMN IF NOT EXISTS reply_to_id            UUID REFERENCES messages(id) ON DELETE SET NULL;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS is_edited              BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS edited_at              TIMESTAMPTZ;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS deleted_for_all        BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS expires_at             TIMESTAMPTZ;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS is_view_once           BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS view_once_consumed_at  TIMESTAMPTZ;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS is_forwarded           BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS forwarded_from_sender  TEXT;

CREATE INDEX IF NOT EXISTS idx_messages_reply_to   ON messages(reply_to_id);
CREATE INDEX IF NOT EXISTS idx_messages_expires_at ON messages(expires_at) WHERE expires_at IS NOT NULL;

-- Table: message_revisions (revision history for edited messages)
CREATE TABLE IF NOT EXISTS message_revisions (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id     UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    ciphertext     TEXT NOT NULL,
    ephemeral_key  TEXT NOT NULL,
    nonce          TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_msg_revisions_msg ON message_revisions(message_id, created_at DESC);

-- Table: message_reactions (emoji reactions on messages)
CREATE TABLE IF NOT EXISTS message_reactions (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id  UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    reaction    TEXT NOT NULL CHECK (reaction <> ''),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_message_reaction UNIQUE (message_id, user_id, reaction)
);

CREATE INDEX IF NOT EXISTS idx_msg_reactions_msg  ON message_reactions(message_id);
CREATE INDEX IF NOT EXISTS idx_msg_reactions_user ON message_reactions(user_id);

-- Table: pinned_messages (pinned messages per conversation)
CREATE TABLE IF NOT EXISTS pinned_messages (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    message_id      UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    pinned_by       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    pinned_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_conv_pinned_msg UNIQUE (conversation_id, message_id)
);

CREATE INDEX IF NOT EXISTS idx_pinned_conv ON pinned_messages(conversation_id, pinned_at DESC);

-- Table: deleted_messages_for_user ("Delete for me")
CREATE TABLE IF NOT EXISTS deleted_messages_for_user (
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message_id  UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    deleted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, message_id)
);

CREATE INDEX IF NOT EXISTS idx_deleted_user_msg ON deleted_messages_for_user(user_id, message_id);

-- ─── 3. Files: View Once Extensions ───────────────────────────────────────────

ALTER TABLE files ADD COLUMN IF NOT EXISTS is_view_once  BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE files ADD COLUMN IF NOT EXISTS consumed_at   TIMESTAMPTZ;
ALTER TABLE files ADD COLUMN IF NOT EXISTS consumed_by   UUID REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_files_view_once ON files(is_view_once, consumed_at);

-- ─── 4. User Conversation States: Archive & Custom Folders ────────────────────

-- Table: user_conversation_states (per-user conversation preferences like archive)
CREATE TABLE IF NOT EXISTS user_conversation_states (
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    is_archived     BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, conversation_id)
);

CREATE INDEX IF NOT EXISTS idx_user_conv_archived ON user_conversation_states(user_id, is_archived);

-- Table: user_chat_folders (custom chat folders)
CREATE TABLE IF NOT EXISTS user_chat_folders (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL CHECK (name <> ''),
    icon        TEXT NOT NULL DEFAULT 'folder',
    position    INT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_user_folders_user ON user_chat_folders(user_id, position ASC);

-- Table: chat_folder_conversations (mapping conversations to custom folders)
CREATE TABLE IF NOT EXISTS chat_folder_conversations (
    folder_id       UUID NOT NULL REFERENCES user_chat_folders(id) ON DELETE CASCADE,
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    PRIMARY KEY (folder_id, conversation_id)
);

CREATE INDEX IF NOT EXISTS idx_folder_convs_folder ON chat_folder_conversations(folder_id);
CREATE INDEX IF NOT EXISTS idx_folder_convs_conv   ON chat_folder_conversations(conversation_id);

COMMIT;