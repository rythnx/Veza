-- Migration 007: Performance optimization indexes for high-throughput messaging
-- Speeds up conversation listings, unread message count calculations, and latest message retrieval.

-- 1. Index for fast latest message retrieval per conversation
CREATE INDEX IF NOT EXISTS idx_messages_latest_perf
    ON messages(conversation_id, created_at DESC)
    WHERE deleted_for_all = FALSE;

-- 2. Index for unread message count aggregation
CREATE INDEX IF NOT EXISTS idx_messages_unread_perf
    ON messages(conversation_id, sender_id)
    WHERE read_at IS NULL AND deleted_for_all = FALSE;

-- 3. Composite index for 1:1 participant pair queries
CREATE INDEX IF NOT EXISTS idx_conversations_participants
    ON conversations(participant_a, participant_b);

-- 4. Fast prekey bundle lookup
CREATE INDEX IF NOT EXISTS idx_user_keys_lookup
    ON user_keys(user_id, updated_at DESC);
