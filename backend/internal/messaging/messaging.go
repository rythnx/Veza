// Package messaging implements conversation and message operations for VEZA.
package messaging

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/files"
)

var (
	// ErrConversationNotFound is returned when a conversation doesn't exist or the user isn't a participant.
	ErrConversationNotFound = errors.New("conversation not found")

	// ErrNotParticipant is returned when the user is not a participant in the conversation.
	ErrNotParticipant = errors.New("not a participant in this conversation")

	// ErrSelfConversation is returned when attempting to start a conversation with oneself.
	ErrSelfConversation = errors.New("cannot create conversation with self")

	// ErrUnencryptedNotAllowed is returned when an unencrypted message is sent.
	ErrUnencryptedNotAllowed = errors.New("unencrypted messages are not permitted; e2ee required")

	// ErrInvalidCiphertext is returned when ciphertext is empty or exceeds the maximum allowed size.
	ErrInvalidCiphertext = errors.New("invalid or excessive ciphertext")

	// ErrInvalidEphemeralKey is returned when the ephemeral key is not a valid 32-byte base64 string.
	ErrInvalidEphemeralKey = errors.New("invalid ephemeral key; expected 32-byte base64 string")

	// ErrInvalidNonce is returned when the nonce is not a valid 24-byte base64 string.
	ErrInvalidNonce = errors.New("invalid nonce; expected 24-byte base64 string")

	// ErrUserBlocked is returned when sending a message between users where one has blocked the other.
	ErrUserBlocked = errors.New("cannot message a blocked user or you have been blocked")

	// ErrMessageNotFound is returned when a requested message cannot be found.
	ErrMessageNotFound = errors.New("message not found")

	// ErrCannotEdit is returned when a user attempts to edit a message they did not author.
	ErrCannotEdit = errors.New("cannot edit message: only original sender can edit")

	// ErrCannotDelete is returned when a user attempts to delete a message for everyone without authorization.
	ErrCannotDelete = errors.New("cannot delete message: only sender or admin can delete for everyone")

	// ErrInvalidReply is returned when the referenced reply message does not belong to the conversation.
	ErrInvalidReply = errors.New("invalid reply: referenced message not found in this conversation")

	// ErrInvalidGroupAvatar is returned when a group avatar does not reference an active standalone image owned by the caller.
	ErrInvalidGroupAvatar = errors.New("avatar file must be an active standalone image owned by the caller")

	// ErrFolderNotFound is returned when a chat folder is not found.
	ErrFolderNotFound = errors.New("chat folder not found")

	// ErrNotGroup is returned when performing group operations on a 1:1 conversation.
	ErrNotGroup = errors.New("conversation is not a group")

	// ErrUnauthorizedAction is returned when a user does not have permission for an action.
	ErrUnauthorizedAction = errors.New("insufficient permissions for this action")

	// ErrGroupFull is returned when a group has reached its member limit.
	ErrGroupFull = errors.New("group has reached maximum capacity")

	// ErrCannotRemoveOwner is returned when attempting to remove the group owner.
	ErrCannotRemoveOwner = errors.New("group owner cannot be removed")

	// ErrInvalidRole is returned when an invalid participant role is provided.
	ErrInvalidRole = errors.New("invalid participant role")

	// ErrViewOnceCannotForward is returned when attempting to forward or re-attach view-once media.
	ErrViewOnceCannotForward = errors.New("view-once attachments cannot be forwarded or re-attached")

	// ErrInvalidViewOnceAttachment is returned when IsViewOnce does not match the attached file's is_view_once metadata.
	ErrInvalidViewOnceAttachment = errors.New("view-once messages require unconsumed view-once attachments")

	// ErrMessageDeleted is returned when attempting to edit a message deleted for everyone.
	ErrMessageDeleted = errors.New("cannot edit a deleted message")

	// ErrMessageExpired is returned when attempting to edit an expired message.
	ErrMessageExpired = errors.New("cannot edit an expired message")

	// ErrCannotEditViewOnce is returned when attempting to edit a view-once message.
	ErrCannotEditViewOnce = errors.New("view-once messages cannot be edited")

	// ErrEditAttachmentsUnsupported is returned when attempting to add or change attachments during an edit.
	ErrEditAttachmentsUnsupported = errors.New("cannot add or modify attachments when editing a message")

	// ErrAttachmentUnavailable is returned when an attached file does not exist or is inactive.
	ErrAttachmentUnavailable = errors.New("attachment file unavailable")
)

// ─── Domain types ─────────────────────────────────────────────────────────────

// Participant is a lightweight user summary embedded in conversation responses.
type Participant struct {
	ID           uuid.UUID  `json:"id"`
	Username     string     `json:"username"`
	DisplayName  string     `json:"display_name"`
	AvatarURL    string     `json:"avatar_url,omitempty"`
	AvatarFileID *uuid.UUID `json:"avatar_file_id,omitempty"`
	Role         string     `json:"role,omitempty"`
}

// GroupMember represents a member of a group chat with user details and group role.
type GroupMember struct {
	ID           uuid.UUID  `json:"id"`
	Username     string     `json:"username"`
	DisplayName  string     `json:"display_name"`
	Tagline      string     `json:"tagline,omitempty"`
	AvatarURL    string     `json:"avatar_url,omitempty"`
	AvatarFileID *uuid.UUID `json:"avatar_file_id,omitempty"`
	Role         string     `json:"role"`
	JoinedAt     time.Time  `json:"joined_at"`
}

// ReactionSummary encapsulates grouped reaction counts and user IDs.
type ReactionSummary struct {
	Reaction string      `json:"reaction"`
	Count    int         `json:"count"`
	Users    []uuid.UUID `json:"users"`
}

// Conversation is the conversation summary returned to the client.
type Conversation struct {
	ID                   uuid.UUID     `json:"id"`
	IsGroup              bool          `json:"is_group"`
	Title                string        `json:"title,omitempty"`
	Description          string        `json:"description,omitempty"`
	AvatarURL            string        `json:"avatar_url,omitempty"`
	AvatarFileID         *uuid.UUID    `json:"avatar_file_id,omitempty"`
	IsPublic             bool          `json:"is_public"`
	MemberLimit          int           `json:"member_limit,omitempty"`
	MemberCount          int           `json:"member_count,omitempty"`
	MyRole               string        `json:"my_role,omitempty"`
	CreatorID            *uuid.UUID    `json:"creator_id,omitempty"`
	OtherUser            Participant   `json:"other_user"`
	Participants         []Participant `json:"participants,omitempty"`
	LastMessage          *Message      `json:"last_message"`
	UnreadCount          int           `json:"unread_count"`
	IsArchived           bool          `json:"is_archived"`
	DisappearingDuration int           `json:"disappearing_duration"`
	CreatedAt            time.Time     `json:"created_at"`
}

// Message is a single chat message (plaintext or E2EE ciphertext).
type Message struct {
	ID                  uuid.UUID         `json:"id"`
	ConversationID      uuid.UUID         `json:"conversation_id"`
	SenderID            uuid.UUID         `json:"sender_id"`
	RecipientID         *uuid.UUID        `json:"recipient_id,omitempty"`
	Body                string            `json:"body,omitempty"`
	IsEncrypted         bool              `json:"is_encrypted"`
	Ciphertext          string            `json:"ciphertext,omitempty"`
	EphemeralKey        string            `json:"ephemeral_key,omitempty"`
	Nonce               string            `json:"nonce,omitempty"`
	ReplyToID           *uuid.UUID        `json:"reply_to_id,omitempty"`
	IsEdited            bool              `json:"is_edited"`
	EditedAt            *time.Time        `json:"edited_at,omitempty"`
	DeletedForAll       bool              `json:"deleted_for_all"`
	ExpiresAt           *time.Time        `json:"expires_at,omitempty"`
	IsViewOnce          bool              `json:"is_view_once"`
	ViewOnceConsumedAt  *time.Time        `json:"view_once_consumed_at,omitempty"`
	IsForwarded         bool              `json:"is_forwarded"`
	ForwardedFromSender string            `json:"forwarded_from_sender,omitempty"`
	SenderName          string            `json:"sender_name,omitempty"`
	SenderUsername      string            `json:"sender_username,omitempty"`
	SenderAvatarURL     string            `json:"sender_avatar_url,omitempty"`
	Reactions           []ReactionSummary `json:"reactions,omitempty"`
	IsPinned            bool              `json:"is_pinned"`
	AttachmentFileIDs   []uuid.UUID       `json:"attachment_file_ids,omitempty"`
	CreatedAt           time.Time         `json:"created_at"`
	DeliveredAt         *time.Time        `json:"delivered_at"`
	ReadAt              *time.Time        `json:"read_at"`
}

// SendMessageInput encapsulates parameters for creating a message.
type SendMessageInput struct {
	Body                string
	IsEncrypted         bool
	Ciphertext          string
	EphemeralKey        string
	Nonce               string
	ReplyToID           *uuid.UUID
	IsViewOnce          bool
	IsForwarded         bool
	ForwardedFromSender string
	AttachmentFileIDs   []uuid.UUID
}

// Folder represents a user's custom chat folder.
type Folder struct {
	ID              uuid.UUID   `json:"id"`
	UserID          uuid.UUID   `json:"user_id"`
	Name            string      `json:"name"`
	Icon            string      `json:"icon"`
	Position        int         `json:"position"`
	ConversationIDs []uuid.UUID `json:"conversation_ids"`
	CreatedAt       time.Time   `json:"created_at"`
}

// ─── Service ──────────────────────────────────────────────────────────────────

// Service implements messaging operations.
type Service struct {
	db  *db.DB
	hub *Hub
}

func participantInvalidationPayload(convID uuid.UUID) string {
	return fmt.Sprintf(`{"conversation_id":%q}`, convID.String())
}

// PublishParticipantInvalidation notifies sibling API instances via PostgreSQL LISTEN/NOTIFY
// on ParticipantInvalidationChannel to purge their in-memory Hub participant cache for convID.
func PublishParticipantInvalidation(ctx context.Context, database *db.DB, convID uuid.UUID) error {
	if database == nil || convID == uuid.Nil {
		return errors.New("messaging.PublishParticipantInvalidation: nil database or invalid conversation ID")
	}
	if err := db.PublishNotification(ctx, database, ParticipantInvalidationChannel, participantInvalidationPayload(convID)); err != nil {
		return fmt.Errorf("messaging.PublishParticipantInvalidation: %w", err)
	}
	return nil
}

// PublishParticipantInvalidationTx emits a participant-cache invalidation inside an active
// transaction so sibling replicas receive it atomically upon Commit and never upon Rollback.
func PublishParticipantInvalidationTx(ctx context.Context, tx *sql.Tx, convID uuid.UUID) error {
	if tx == nil || convID == uuid.Nil {
		return errors.New("messaging.PublishParticipantInvalidationTx: nil transaction or invalid conversation ID")
	}
	if err := db.PublishNotificationTx(ctx, tx, ParticipantInvalidationChannel, participantInvalidationPayload(convID)); err != nil {
		return fmt.Errorf("messaging.PublishParticipantInvalidationTx: %w", err)
	}
	return nil
}

func (s *Service) invalidateLocalParticipantCache(convID uuid.UUID) {
	if s.hub != nil {
		s.hub.InvalidateParticipantCache(convID)
	}
}

// NewService creates a messaging.Service.
func NewService(database *db.DB, hub *Hub) *Service {
	return &Service{db: database, hub: hub}
}

// GetOrCreateConversation returns the existing 1:1 conversation between two users,
// or creates one if it doesn't exist.
func (s *Service) GetOrCreateConversation(ctx context.Context, callerID, otherID uuid.UUID) (*Conversation, error) {
	if callerID == otherID {
		return nil, ErrSelfConversation
	}

	// Check if either user has blocked the other
	var blockedCount int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM blocked_users
		WHERE (blocker_id = $1 AND blocked_id = $2)
		   OR (blocker_id = $2 AND blocked_id = $1)
	`, callerID, otherID).Scan(&blockedCount)
	if err != nil {
		return nil, fmt.Errorf("messaging.GetOrCreateConversation: block check: %w", err)
	}
	if blockedCount > 0 {
		return nil, ErrUserBlocked
	}

	a, b := normalizedPair(callerID, otherID)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("messaging.GetOrCreate: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var convID uuid.UUID
	err = tx.QueryRowContext(ctx, `
		INSERT INTO conversations (participant_a, participant_b, is_group)
		VALUES ($1, $2, FALSE)
		ON CONFLICT (participant_a, participant_b) DO UPDATE SET participant_a = EXCLUDED.participant_a
		RETURNING id
	`, a, b).Scan(&convID)
	if err != nil {
		return nil, fmt.Errorf("messaging.GetOrCreate: upsert: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("messaging.GetOrCreate: commit: %w", err)
	}

	return s.getConversation(ctx, convID, callerID)
}

func verifyGroupAvatarFileTx(ctx context.Context, tx *sql.Tx, callerID, fileID uuid.UUID) error {
	if err := files.LockFileForUpdate(ctx, tx, fileID); err != nil {
		if errors.Is(err, files.ErrFileNotFound) {
			return ErrInvalidGroupAvatar
		}
		return fmt.Errorf("messaging: lock group avatar: %w", err)
	}
	return verifyGroupAvatarFileLockedTx(ctx, tx, callerID, fileID)
}

func verifyGroupAvatarFileLockedTx(ctx context.Context, tx *sql.Tx, callerID, fileID uuid.UUID) error {
	var (
		ownerID         uuid.UUID
		convID          *uuid.UUID
		mimeType        string
		fileStatus      string
		isViewOnce      bool
		storageCategory string
	)
	err := tx.QueryRowContext(ctx, `
		SELECT owner_id, conversation_id, COALESCE(mime_type, ''), COALESCE(status, 'active'),
		       COALESCE(is_view_once, FALSE), COALESCE(storage_category, '')
		FROM files
		WHERE id = $1
	`, fileID).Scan(&ownerID, &convID, &mimeType, &fileStatus, &isViewOnce, &storageCategory)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidGroupAvatar
	}
	if err != nil {
		return fmt.Errorf("messaging: verify group avatar: %w", err)
	}
	if fileStatus != "active" || ownerID != callerID || convID != nil || isViewOnce ||
		storageCategory == "chat-archives" || storageCategory == "user-data" {
		return ErrInvalidGroupAvatar
	}
	switch strings.ToLower(strings.TrimSpace(mimeType)) {
	case "image/jpeg", "image/png", "image/webp", "image/gif":
		return nil
	default:
		return ErrInvalidGroupAvatar
	}
}

// CreateGroupConversation creates a new multi-participant group conversation.
func (s *Service) CreateGroupConversation(ctx context.Context, creatorID uuid.UUID, title string, participantIDs []uuid.UUID) (*Conversation, error) {
	return s.CreateGroupConversationWithDetails(ctx, creatorID, title, "", nil, false, participantIDs)
}

// CreateGroupConversationWithDetails creates a new multi-participant group conversation with extended metadata.
func (s *Service) CreateGroupConversationWithDetails(
	ctx context.Context,
	creatorID uuid.UUID,
	title, description string,
	avatarFileID *uuid.UUID,
	isPublic bool,
	participantIDs []uuid.UUID,
) (*Conversation, error) {
	cleanTitle := strings.TrimSpace(title)
	if cleanTitle == "" {
		return nil, errors.New("group title cannot be empty")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("messaging.CreateGroup: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	if avatarFileID != nil && *avatarFileID == uuid.Nil {
		avatarFileID = nil
	}
	if avatarFileID != nil {
		if err := verifyGroupAvatarFileTx(ctx, tx, creatorID, *avatarFileID); err != nil {
			return nil, err
		}
	}

	var convID uuid.UUID
	err = tx.QueryRowContext(ctx, `
		INSERT INTO conversations (is_group, title, creator_id, description, avatar_file_id, is_public)
		VALUES (TRUE, $1, $2, $3, $4, $5)
		RETURNING id
	`, cleanTitle, creatorID, strings.TrimSpace(description), avatarFileID, isPublic).Scan(&convID)
	if err != nil {
		return nil, fmt.Errorf("messaging.CreateGroup: insert conv: %w", err)
	}

	// Add creator as owner
	_, err = tx.ExecContext(ctx, `
		INSERT INTO conversation_participants (conversation_id, user_id, role)
		VALUES ($1, $2, 'owner')
	`, convID, creatorID)
	if err != nil {
		return nil, fmt.Errorf("messaging.CreateGroup: add creator: %w", err)
	}

	// Add other participants (filtering duplicates, creator self-inclusion, inactive accounts, and blocked relationships)
	seen := map[uuid.UUID]bool{creatorID: true}
	addedCount := 0
	for _, pid := range participantIDs {
		if pid == uuid.Nil || seen[pid] {
			continue
		}
		seen[pid] = true

		var active bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND COALESCE(account_status, 'active') = 'active')
		`, pid).Scan(&active); err != nil {
			return nil, fmt.Errorf("messaging.CreateGroup: check active user %s: %w", pid, err)
		}
		if !active {
			continue
		}

		var blockedCount int
		err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM blocked_users
			WHERE (blocker_id = $1 AND blocked_id = $2)
			   OR (blocker_id = $2 AND blocked_id = $1)
		`, creatorID, pid).Scan(&blockedCount)
		if err != nil {
			return nil, fmt.Errorf("messaging.CreateGroup: check block for %s: %w", pid, err)
		}
		if blockedCount > 0 {
			continue
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO conversation_participants (conversation_id, user_id, role)
			VALUES ($1, $2, 'member')
			ON CONFLICT (conversation_id, user_id) DO NOTHING
		`, convID, pid)
		if err != nil {
			return nil, fmt.Errorf("messaging.CreateGroup: add member %s: %w", pid, err)
		}
		addedCount++
	}

	if !isPublic && addedCount == 0 {
		return nil, errors.New("group must include at least one other non-blocked participant")
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("messaging.CreateGroup: commit: %w", err)
	}

	conv, err := s.getConversation(ctx, convID, creatorID)
	if err != nil {
		return nil, err
	}

	// Notify all participants
	parts, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(parts) > 0 {
		s.hub.SendToUsers(parts, Event{
			Type:    "conversation.created",
			Payload: conv,
		})
	}

	return conv, nil
}

// ListConversations returns all conversations for the calling user, ordered by last message.
func (s *Service) ListConversations(ctx context.Context, callerID uuid.UUID) ([]Conversation, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			c.id,
			c.is_group,
			COALESCE(c.title, ''),
			COALESCE(c.disappearing_duration, 0),
			COALESCE(ucs.is_archived, FALSE),
			CASE 
				WHEN c.is_group THEN NULL
				WHEN c.participant_a = $1 THEN c.participant_b 
				ELSE c.participant_a 
			END AS other_id,
			COALESCE(u.username, ''), 
			COALESCE(u.display_name, ''),
			u.avatar_file_id,
			c.created_at,
			CASE 
				WHEN blk.is_blocked THEN 0
				ELSE (SELECT COUNT(*) FROM messages m 
				      WHERE m.conversation_id = c.id 
				        AND m.sender_id <> $1 
				        AND m.read_at IS NULL
				        AND m.deleted_for_all = FALSE
				        AND (m.expires_at IS NULL OR m.expires_at > now())
				        AND NOT EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = m.id AND d.user_id = $1))
			END AS unread_count,
			CASE WHEN blk.is_blocked THEN NULL ELSE lm.id END,
			lm.sender_id, lm.recipient_id, COALESCE(lm.body, ''),
			COALESCE(lm.is_encrypted, FALSE), COALESCE(lm.ciphertext, ''),
			COALESCE(lm.ephemeral_key, ''), COALESCE(lm.nonce, ''),
			COALESCE(lm.deleted_for_all, FALSE),
			lm.created_at, lm.delivered_at, lm.read_at,
			COALESCE(c.description, ''),
			c.avatar_file_id,
			COALESCE(c.is_public, FALSE),
			COALESCE(c.member_limit, 200),
			c.creator_id,
			CASE WHEN c.is_group THEN (SELECT COUNT(*) FROM conversation_participants WHERE conversation_id = c.id) ELSE 2 END,
			(SELECT role FROM conversation_participants WHERE conversation_id = c.id AND user_id = $1)
		FROM conversations c
		LEFT JOIN user_conversation_states ucs ON ucs.conversation_id = c.id AND ucs.user_id = $1
		LEFT JOIN users u ON u.id = CASE 
			WHEN c.is_group THEN NULL
			WHEN c.participant_a = $1 THEN c.participant_b 
			ELSE c.participant_a 
		END
		LEFT JOIN LATERAL (
			SELECT EXISTS(
				SELECT 1 FROM blocked_users b
				WHERE NOT c.is_group AND (
					(b.blocker_id = $1 AND b.blocked_id = CASE WHEN c.participant_a = $1 THEN c.participant_b ELSE c.participant_a END)
					OR (b.blocker_id = CASE WHEN c.participant_a = $1 THEN c.participant_b ELSE c.participant_a END AND b.blocked_id = $1)
				)
			) AS is_blocked
		) blk ON true
		LEFT JOIN LATERAL (
			SELECT id, sender_id, recipient_id, body, is_encrypted, ciphertext, ephemeral_key, nonce, deleted_for_all, created_at, delivered_at, read_at
			FROM messages
			WHERE conversation_id = c.id
			  AND deleted_for_all = FALSE
			  AND (expires_at IS NULL OR expires_at > now())
			  AND id NOT IN (SELECT message_id FROM deleted_messages_for_user WHERE user_id = $1)
			ORDER BY created_at DESC
			LIMIT 1
		) lm ON true
		WHERE (c.is_group = FALSE AND (c.participant_a = $1 OR c.participant_b = $1))
		   OR (c.is_group = TRUE AND EXISTS (SELECT 1 FROM conversation_participants WHERE conversation_id = c.id AND user_id = $1))
		ORDER BY lm.created_at DESC NULLS LAST, c.created_at DESC
	`, callerID)
	if err != nil {
		return nil, fmt.Errorf("messaging.ListConversations: %w", err)
	}
	defer rows.Close()

	var convs []Conversation
	for rows.Next() {
		var conv Conversation
		var otherUserID *uuid.UUID
		var otherAvatarFileID *uuid.UUID
		var msgID, msgSenderID, msgRecipientID *uuid.UUID
		var body, ciphertext, ephemeralKey, nonce *string
		var isEncrypted, deletedForAll *bool
		var msgCreatedAt, deliveredAt, readAt *time.Time
		var groupAvatarFileID, creatorID *uuid.UUID
		var myRole sql.NullString

		err := rows.Scan(
			&conv.ID, &conv.IsGroup, &conv.Title, &conv.DisappearingDuration, &conv.IsArchived,
			&otherUserID, &conv.OtherUser.Username, &conv.OtherUser.DisplayName,
			&otherAvatarFileID,
			&conv.CreatedAt, &conv.UnreadCount,
			&msgID, &msgSenderID, &msgRecipientID, &body,
			&isEncrypted, &ciphertext, &ephemeralKey, &nonce, &deletedForAll,
			&msgCreatedAt, &deliveredAt, &readAt,
			&conv.Description, &groupAvatarFileID, &conv.IsPublic, &conv.MemberLimit,
			&creatorID, &conv.MemberCount, &myRole,
		)
		if err != nil {
			return nil, fmt.Errorf("messaging.ListConversations: scan: %w", err)
		}

		if otherUserID != nil {
			conv.OtherUser.ID = *otherUserID
		}
		conv.CreatorID = creatorID
		conv.AvatarFileID = groupAvatarFileID
		if myRole.Valid {
			conv.MyRole = myRole.String
		}

		if otherAvatarFileID != nil {
			conv.OtherUser.AvatarFileID = otherAvatarFileID
			conv.OtherUser.AvatarURL = fmt.Sprintf("/api/v1/files/%s", otherAvatarFileID.String())
		}

		if conv.IsGroup {
			if conv.Title != "" {
				conv.OtherUser.DisplayName = conv.Title
				conv.OtherUser.Username = conv.Title
			}
			if groupAvatarFileID != nil {
				conv.AvatarURL = fmt.Sprintf("/api/v1/files/%s", groupAvatarFileID.String())
				conv.OtherUser.AvatarFileID = groupAvatarFileID
				conv.OtherUser.AvatarURL = conv.AvatarURL
			}
		}

		if msgID != nil && msgCreatedAt != nil {
			conv.LastMessage = &Message{
				ID:             *msgID,
				ConversationID: conv.ID,
				SenderID:       *msgSenderID,
				RecipientID:    msgRecipientID,
				Body:           *body,
				IsEncrypted:    *isEncrypted,
				Ciphertext:     *ciphertext,
				EphemeralKey:   *ephemeralKey,
				Nonce:          *nonce,
				DeletedForAll:  deletedForAll != nil && *deletedForAll,
				CreatedAt:      *msgCreatedAt,
				DeliveredAt:    deliveredAt,
				ReadAt:         readAt,
			}
		}

		convs = append(convs, conv)
	}
	return convs, rows.Err()
}

// GetMessages returns paginated messages for a conversation with full reactions, pin status, and reply metadata.
// The before parameter is a compound cursor: beforeTime and beforeID together implement stable keyset pagination
// over (created_at DESC, id DESC). When beforeTime is non-nil, beforeID must also be non-nil so that messages
// with the same timestamp at a page boundary are neither skipped nor duplicated.
func (s *Service) GetMessages(ctx context.Context, callerID, convID uuid.UUID, limit int, before *time.Time, beforeID *uuid.UUID) ([]Message, error) {
	if err := s.assertParticipant(ctx, callerID, convID); err != nil {
		return nil, err
	}

	// Verify block status for 1:1 conversations
	var isGroup bool
	var otherID *uuid.UUID
	err := s.db.QueryRowContext(ctx, `
		SELECT is_group, CASE WHEN participant_a = $1 THEN participant_b ELSE participant_a END
		FROM conversations WHERE id = $2
	`, callerID, convID).Scan(&isGroup, &otherID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrConversationNotFound
		}
		return nil, fmt.Errorf("messaging.ListMessages: query conv: %w", err)
	}
	if !isGroup && otherID != nil {
		var blockedCount int
		err = s.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM blocked_users
			WHERE (blocker_id = $1 AND blocked_id = $2)
			   OR (blocker_id = $2 AND blocked_id = $1)
		`, callerID, *otherID).Scan(&blockedCount)
		if err != nil {
			return nil, fmt.Errorf("messaging.ListMessages: block check: %w", err)
		}
		if blockedCount > 0 {
			return nil, ErrUserBlocked
		}
	}

	if limit <= 0 || limit > 100 {
		limit = 50
	}

	baseQuery := `
		SELECT id, conversation_id, sender_id, recipient_id, COALESCE(body, ''),
		       is_encrypted, COALESCE(ciphertext, ''), COALESCE(ephemeral_key, ''), COALESCE(nonce, ''),
		       reply_to_id, is_edited, edited_at, deleted_for_all, expires_at,
		       is_view_once, view_once_consumed_at, is_forwarded, COALESCE(forwarded_from_sender, ''),
		       created_at, delivered_at, read_at
		FROM messages
		WHERE conversation_id = $1
		  AND id NOT IN (SELECT message_id FROM deleted_messages_for_user WHERE user_id = $2)
		  AND (expires_at IS NULL OR expires_at > now())`

	var rows *sql.Rows
	if before != nil && beforeID != nil {
		// Compound keyset cursor: (created_at DESC, id DESC)
		// Correctly handles the case where multiple messages share the same created_at timestamp.
		rows, err = s.db.QueryContext(ctx, baseQuery+
			` AND (created_at < $3 OR (created_at = $3 AND id < $4)) ORDER BY created_at DESC, id DESC LIMIT $5`,
			convID, callerID, before, beforeID, limit)
	} else if before != nil {
		// Fallback: timestamp-only cursor (may miss ties at boundary — use beforeID when available)
		rows, err = s.db.QueryContext(ctx, baseQuery+` AND created_at < $3 ORDER BY created_at DESC, id DESC LIMIT $4`, convID, callerID, before, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, baseQuery+` ORDER BY created_at DESC, id DESC LIMIT $3`, convID, callerID, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("messaging.GetMessages: %w", err)
	}
	defer rows.Close()

	var msgs []Message
	var msgIDs []uuid.UUID
	for rows.Next() {
		var m Message
		if err := rows.Scan(
			&m.ID, &m.ConversationID, &m.SenderID, &m.RecipientID, &m.Body,
			&m.IsEncrypted, &m.Ciphertext, &m.EphemeralKey, &m.Nonce,
			&m.ReplyToID, &m.IsEdited, &m.EditedAt, &m.DeletedForAll, &m.ExpiresAt,
			&m.IsViewOnce, &m.ViewOnceConsumedAt, &m.IsForwarded, &m.ForwardedFromSender,
			&m.CreatedAt, &m.DeliveredAt, &m.ReadAt,
		); err != nil {
			return nil, fmt.Errorf("messaging.GetMessages: scan: %w", err)
		}
		if m.DeletedForAll {
			m.Ciphertext = ""
			m.Body = ""
		}
		msgs = append(msgs, m)
		msgIDs = append(msgIDs, m.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("messaging.GetMessages: rows error: %w", err)
	}

	if len(msgs) == 0 {
		return msgs, nil
	}

	// 1. Fetch pinned message IDs
	pinnedMap := make(map[uuid.UUID]bool)
	pinRows, err := s.db.QueryContext(ctx, `
		SELECT message_id FROM pinned_messages WHERE conversation_id = $1
	`, convID)
	if err != nil {
		return nil, fmt.Errorf("messaging.GetMessages: query pins: %w", err)
	}
	for pinRows.Next() {
		var mid uuid.UUID
		if err := pinRows.Scan(&mid); err != nil {
			pinRows.Close()
			return nil, fmt.Errorf("messaging.GetMessages: scan pin: %w", err)
		}
		pinnedMap[mid] = true
	}
	if err := pinRows.Err(); err != nil {
		pinRows.Close()
		return nil, fmt.Errorf("messaging.GetMessages: pinRows error: %w", err)
	}
	pinRows.Close()

	// 2. Fetch reactions
	reactionMap := make(map[uuid.UUID]map[string][]uuid.UUID)
	reactRows, err := s.db.QueryContext(ctx, `
		SELECT message_id, user_id, reaction
		FROM message_reactions
		WHERE message_id = ANY($1)
		ORDER BY created_at ASC
	`, pq.Array(msgIDs))
	if err != nil {
		return nil, fmt.Errorf("messaging.GetMessages: query reactions: %w", err)
	}
	for reactRows.Next() {
		var mid, uid uuid.UUID
		var r string
		if err := reactRows.Scan(&mid, &uid, &r); err != nil {
			reactRows.Close()
			return nil, fmt.Errorf("messaging.GetMessages: scan reaction: %w", err)
		}
		if reactionMap[mid] == nil {
			reactionMap[mid] = make(map[string][]uuid.UUID)
		}
		reactionMap[mid][r] = append(reactionMap[mid][r], uid)
	}
	if err := reactRows.Err(); err != nil {
		reactRows.Close()
		return nil, fmt.Errorf("messaging.GetMessages: reactRows error: %w", err)
	}
	reactRows.Close()

	for i := range msgs {
		msgs[i].IsPinned = pinnedMap[msgs[i].ID]
		if rGroup, ok := reactionMap[msgs[i].ID]; ok {
			var summaries []ReactionSummary
			for reactionStr, userList := range rGroup {
				summaries = append(summaries, ReactionSummary{
					Reaction: reactionStr,
					Count:    len(userList),
					Users:    userList,
				})
			}
			msgs[i].Reactions = summaries
		}
	}

	// 3. Fetch sender identity information for group/multi-user presentation
	senderSet := make(map[uuid.UUID]bool)
	var senderIDs []uuid.UUID
	for _, msg := range msgs {
		if !senderSet[msg.SenderID] {
			senderSet[msg.SenderID] = true
			senderIDs = append(senderIDs, msg.SenderID)
		}
	}
	if len(senderIDs) > 0 {
		type senderInfo struct {
			name      string
			username  string
			avatarURL string
		}
		senderInfoMap := make(map[uuid.UUID]senderInfo)
		uRows, err := s.db.QueryContext(ctx, `
			SELECT id, COALESCE(NULLIF(display_name, ''), username), username, avatar_file_id
			FROM users
			WHERE id = ANY($1)
		`, pq.Array(senderIDs))
		if err != nil {
			return nil, fmt.Errorf("messaging.GetMessages: query senders: %w", err)
		}
		for uRows.Next() {
			var uid uuid.UUID
			var name, username string
			var avatarFileID *uuid.UUID
			if err := uRows.Scan(&uid, &name, &username, &avatarFileID); err != nil {
				uRows.Close()
				return nil, fmt.Errorf("messaging.GetMessages: scan sender: %w", err)
			}
			var avatarURL string
			if avatarFileID != nil && *avatarFileID != uuid.Nil {
				avatarURL = "/api/v1/files/" + avatarFileID.String()
			}
			senderInfoMap[uid] = senderInfo{name: name, username: username, avatarURL: avatarURL}
		}
		if err := uRows.Err(); err != nil {
			uRows.Close()
			return nil, fmt.Errorf("messaging.GetMessages: senderRows error: %w", err)
		}
		uRows.Close()
		for i := range msgs {
			if sInfo, ok := senderInfoMap[msgs[i].SenderID]; ok {
				msgs[i].SenderName = sInfo.name
				msgs[i].SenderUsername = sInfo.username
				msgs[i].SenderAvatarURL = sInfo.avatarURL
			}
		}
	}

	// 4. Fetch message attachments
	attRows, err := s.db.QueryContext(ctx, `
		SELECT message_id, file_id
		FROM message_attachments
		WHERE message_id = ANY($1)
	`, pq.Array(msgIDs))
	if err != nil {
		return nil, fmt.Errorf("messaging.GetMessages: query attachments: %w", err)
	}
	attachmentMap := make(map[uuid.UUID][]uuid.UUID)
	for attRows.Next() {
		var mid, fid uuid.UUID
		if err := attRows.Scan(&mid, &fid); err != nil {
			attRows.Close()
			return nil, fmt.Errorf("messaging.GetMessages: scan attachment: %w", err)
		}
		attachmentMap[mid] = append(attachmentMap[mid], fid)
	}
	if err := attRows.Err(); err != nil {
		attRows.Close()
		return nil, fmt.Errorf("messaging.GetMessages: attRows error: %w", err)
	}
	attRows.Close()
	for i := range msgs {
		if fids, ok := attachmentMap[msgs[i].ID]; ok {
			msgs[i].AttachmentFileIDs = fids
		}
	}

	return msgs, rows.Err()
}

// ValidateSendMessageInput validates that the message satisfies strict E2EE requirements.
func ValidateSendMessageInput(in SendMessageInput) error {
	if !in.IsEncrypted || in.Ciphertext == "" {
		return ErrUnencryptedNotAllowed
	}
	if in.IsForwarded && in.IsViewOnce {
		return ErrViewOnceCannotForward
	}
	if in.IsViewOnce && len(files.UniqueSortedUUIDs(in.AttachmentFileIDs...)) == 0 {
		return ErrInvalidViewOnceAttachment
	}
	if len(in.Ciphertext) > 350000 {
		return ErrInvalidCiphertext
	}
	ephemBytes, err := base64.StdEncoding.DecodeString(in.EphemeralKey)
	if err != nil || len(ephemBytes) != 32 {
		return ErrInvalidEphemeralKey
	}
	nonceBytes, err := base64.StdEncoding.DecodeString(in.Nonce)
	if err != nil || len(nonceBytes) != 24 {
		return ErrInvalidNonce
	}
	return nil
}

// SendMessage inserts a new E2EE encrypted message, handles disappearing message duration, and broadcasts over WebSocket.
// All conversation membership, block status, reply, timer, and attachment checks run inside the transaction
// under deterministic locking order: conversations(FOR SHARE) -> conversation_participants -> messages -> files(sorted).
func (s *Service) SendMessage(ctx context.Context, callerID, convID uuid.UUID, in SendMessageInput) (*Message, error) {
	if err := ValidateSendMessageInput(in); err != nil {
		return nil, err
	}

	var m Message
	err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		m = Message{}

		var (
			isGroup              bool
			disappearingDuration int
			recipientID          *uuid.UUID
			partA                *uuid.UUID
			partB                *uuid.UUID
		)
		err := tx.QueryRowContext(ctx, `
			SELECT is_group, COALESCE(disappearing_duration, 0),
			       CASE WHEN is_group THEN NULL WHEN participant_a = $1 THEN participant_b ELSE participant_a END,
			       participant_a, participant_b
			FROM conversations
			WHERE id = $2
			FOR SHARE
		`, callerID, convID).Scan(&isGroup, &disappearingDuration, &recipientID, &partA, &partB)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConversationNotFound
		}
		if err != nil {
			return fmt.Errorf("messaging.SendMessage: query conv: %w", err)
		}

		if isGroup {
			var memberCheck int
			err := tx.QueryRowContext(ctx, `
				SELECT 1 FROM conversation_participants
				WHERE conversation_id = $1 AND user_id = $2
				FOR SHARE
			`, convID, callerID).Scan(&memberCheck)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotParticipant
			}
			if err != nil {
				return fmt.Errorf("messaging.SendMessage: check group membership: %w", err)
			}
		} else {
			isDirectParticipant := (partA != nil && *partA == callerID) || (partB != nil && *partB == callerID)
			if !isDirectParticipant {
				return ErrNotParticipant
			}
		}

		// For 1:1 conversations, verify block status inside the locked transaction
		if !isGroup && recipientID != nil {
			var blockedCount int
			err = tx.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM blocked_users
				WHERE (blocker_id = $1 AND blocked_id = $2)
				   OR (blocker_id = $2 AND blocked_id = $1)
			`, callerID, *recipientID).Scan(&blockedCount)
			if err != nil {
				return fmt.Errorf("messaging.SendMessage: block check: %w", err)
			}
			if blockedCount > 0 {
				return ErrUserBlocked
			}
		}

		// Verify reply_to_id belongs to this conversation and is still active inside tx
		if in.ReplyToID != nil {
			var replyConvID uuid.UUID
			err := tx.QueryRowContext(ctx, `
				SELECT conversation_id FROM messages
				WHERE id = $1
				  AND deleted_for_all = FALSE
				  AND (expires_at IS NULL OR expires_at > now())
			`, *in.ReplyToID).Scan(&replyConvID)
			if err != nil || replyConvID != convID {
				return ErrInvalidReply
			}
		}

		var expiresAt *time.Time
		if disappearingDuration > 0 {
			exp := time.Now().Add(time.Duration(disappearingDuration) * time.Second)
			expiresAt = &exp
		}

		err = tx.QueryRowContext(ctx, `
			INSERT INTO messages (
				conversation_id, sender_id, recipient_id, body, is_encrypted, ciphertext, ephemeral_key, nonce,
				reply_to_id, is_view_once, expires_at, is_forwarded, forwarded_from_sender
			)
			VALUES ($1, $2, $3, NULL, TRUE, $4, $5, $6, $7, $8, $9, $10, $11)
			RETURNING id, conversation_id, sender_id, recipient_id, COALESCE(body, ''),
			          is_encrypted, COALESCE(ciphertext, ''), COALESCE(ephemeral_key, ''), COALESCE(nonce, ''),
			          reply_to_id, is_edited, edited_at, deleted_for_all, expires_at,
			          is_view_once, view_once_consumed_at, is_forwarded, COALESCE(forwarded_from_sender, ''),
			          created_at, delivered_at, read_at
		`, convID, callerID, recipientID, in.Ciphertext, in.EphemeralKey, in.Nonce,
			in.ReplyToID, in.IsViewOnce, expiresAt, in.IsForwarded, in.ForwardedFromSender).Scan(
			&m.ID, &m.ConversationID, &m.SenderID, &m.RecipientID, &m.Body,
			&m.IsEncrypted, &m.Ciphertext, &m.EphemeralKey, &m.Nonce,
			&m.ReplyToID, &m.IsEdited, &m.EditedAt, &m.DeletedForAll, &m.ExpiresAt,
			&m.IsViewOnce, &m.ViewOnceConsumedAt, &m.IsForwarded, &m.ForwardedFromSender,
			&m.CreatedAt, &m.DeliveredAt, &m.ReadAt,
		)
		if err != nil {
			return fmt.Errorf("messaging.SendMessage: %w", err)
		}

		// Lock and validate attachment files in deterministic ascending UUID order to prevent lock-order inversions.
		lockOrder := files.UniqueSortedUUIDs(in.AttachmentFileIDs...)
		hasViewOnceAttachment := false
		hasNonViewOnceAttachment := false
		for _, attFileID := range lockOrder {
			var fileOwnerID uuid.UUID
			var fileStatus string
			var attIsViewOnce bool
			var consumedAt *time.Time
			var storageCategory string
			err = tx.QueryRowContext(ctx, `
				SELECT owner_id, COALESCE(status, 'active'), COALESCE(is_view_once, FALSE), consumed_at,
				       COALESCE(storage_category, 'attachments')
				FROM files
				WHERE id = $1
				FOR UPDATE
			`, attFileID).Scan(&fileOwnerID, &fileStatus, &attIsViewOnce, &consumedAt, &storageCategory)
			if errors.Is(err, sql.ErrNoRows) || fileStatus != "active" {
				return ErrAttachmentUnavailable
			}
			if err != nil {
				return fmt.Errorf("messaging.SendMessage: verify attachment: %w", err)
			}
			if storageCategory == "chat-archives" || storageCategory == "user-data" {
				return ErrAttachmentUnavailable
			}
			var isAvatar bool
			if err := tx.QueryRowContext(ctx, `
				SELECT EXISTS(SELECT 1 FROM users WHERE avatar_file_id = $1)
				    OR EXISTS(SELECT 1 FROM conversations WHERE avatar_file_id = $1)
			`, attFileID).Scan(&isAvatar); err != nil {
				return fmt.Errorf("messaging.SendMessage: check avatar attachment: %w", err)
			}
			if isAvatar {
				return ErrAttachmentUnavailable
			}
			if attIsViewOnce {
				// View-once media is strictly single-message, non-forwardable, and non-reattachable.
				if in.IsForwarded || fileOwnerID != callerID || consumedAt != nil {
					return ErrViewOnceCannotForward
				}
				var alreadyAttached bool
				if err := tx.QueryRowContext(ctx, `
					SELECT EXISTS(SELECT 1 FROM message_attachments WHERE file_id = $1)
				`, attFileID).Scan(&alreadyAttached); err != nil {
					return fmt.Errorf("messaging.SendMessage: check existing view-once attachment: %w", err)
				}
				if alreadyAttached {
					return ErrViewOnceCannotForward
				}
				hasViewOnceAttachment = true
			} else {
				hasNonViewOnceAttachment = true
				if in.IsViewOnce {
					if fileOwnerID != callerID {
						return ErrViewOnceCannotForward
					}
					return ErrInvalidViewOnceAttachment
				}
			}
			if fileOwnerID != callerID {
				var canAccess bool
				err = tx.QueryRowContext(ctx, `
					SELECT EXISTS (
						SELECT 1 FROM message_attachments ma
						JOIN messages m ON m.id = ma.message_id
						JOIN conversations c ON c.id = m.conversation_id
						WHERE ma.file_id = $1
						  AND m.deleted_for_all = FALSE
						  AND (m.expires_at IS NULL OR m.expires_at > now())
						  AND NOT EXISTS (
							SELECT 1 FROM deleted_messages_for_user d
							WHERE d.message_id = m.id AND d.user_id = $2
						  )
						  AND (
							(c.is_group = FALSE AND (c.participant_a = $2 OR c.participant_b = $2))
							OR (c.is_group = TRUE AND EXISTS (
								SELECT 1 FROM conversation_participants cp
								WHERE cp.conversation_id = c.id AND cp.user_id = $2
							))
						  )
					)
				`, attFileID, callerID).Scan(&canAccess)
				if err != nil || !canAccess {
					return ErrNotParticipant
				}
			}
		}
		if hasViewOnceAttachment && hasNonViewOnceAttachment {
			return ErrInvalidViewOnceAttachment
		}
		if hasViewOnceAttachment && !m.IsViewOnce {
			if _, err := tx.ExecContext(ctx, `UPDATE messages SET is_view_once = TRUE WHERE id = $1`, m.ID); err != nil {
				return fmt.Errorf("messaging.SendMessage: enforce view-once message flag: %w", err)
			}
			m.IsViewOnce = true
		}

		// Link attachments preserving caller slice order while deduplicating IDs.
		seen := make(map[uuid.UUID]struct{}, len(in.AttachmentFileIDs))
		for _, attFileID := range in.AttachmentFileIDs {
			if attFileID == uuid.Nil {
				continue
			}
			if _, ok := seen[attFileID]; ok {
				continue
			}
			seen[attFileID] = struct{}{}

			_, err = tx.ExecContext(ctx, `
				INSERT INTO message_attachments (message_id, file_id)
				VALUES ($1, $2)
				ON CONFLICT DO NOTHING
			`, m.ID, attFileID)
			if err != nil && !strings.Contains(err.Error(), "does not exist") {
				return fmt.Errorf("messaging.SendMessage: link attachment: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE files SET conversation_id = $1 WHERE id = $2 AND conversation_id IS NULL
			`, convID, attFileID); err != nil {
				return fmt.Errorf("messaging.SendMessage: bind attachment conversation: %w", err)
			}
			m.AttachmentFileIDs = append(m.AttachmentFileIDs, attFileID)
		}

		return nil
	})
	if err != nil {
		if errors.Is(err, ErrConversationNotFound) ||
			errors.Is(err, ErrNotParticipant) ||
			errors.Is(err, ErrUserBlocked) ||
			errors.Is(err, ErrInvalidReply) ||
			errors.Is(err, ErrViewOnceCannotForward) ||
			errors.Is(err, ErrInvalidViewOnceAttachment) ||
			errors.Is(err, ErrAttachmentUnavailable) ||
			strings.HasPrefix(err.Error(), "messaging.SendMessage:") {
			return nil, err
		}
		return nil, fmt.Errorf("messaging.SendMessage: commit: %w", err)
	}

	// Attach sender details for immediate WebSocket delivery & return
	var sName, sUsername string
	var sAvatarFileID *uuid.UUID
	_ = s.db.QueryRowContext(ctx, `
		SELECT COALESCE(NULLIF(display_name, ''), username), username, avatar_file_id
		FROM users WHERE id = $1
	`, callerID).Scan(&sName, &sUsername, &sAvatarFileID)
	m.SenderName = sName
	m.SenderUsername = sUsername
	if sAvatarFileID != nil && *sAvatarFileID != uuid.Nil {
		m.SenderAvatarURL = "/api/v1/files/" + sAvatarFileID.String()
	}

	// Broadcast in real-time to all conversation participants
	participants, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(participants) > 0 {
		s.hub.SendToUsers(participants, Event{
			Type:    EventMessageCreated,
			Payload: m,
		})
	}

	return &m, nil
}

// EditMessage edits a previously sent message, records a revision, and broadcasts the update.
func (s *Service) EditMessage(ctx context.Context, callerID, convID, msgID uuid.UUID, in SendMessageInput) (*Message, error) {
	if err := ValidateSendMessageInput(in); err != nil {
		return nil, err
	}
	if in.IsViewOnce {
		if in.IsForwarded {
			return nil, ErrViewOnceCannotForward
		}
		return nil, ErrInvalidViewOnceAttachment
	}
	if len(in.AttachmentFileIDs) > 0 {
		return nil, ErrEditAttachmentsUnsupported
	}

	var m Message
	err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := lockConversationAndVerifyParticipantTx(ctx, tx, callerID, convID, true); err != nil {
			return err
		}

		var senderID uuid.UUID
		var oldCiphertext, oldEphem, oldNonce string
		var deletedForAll, isViewOnce bool
		var expiresAt sql.NullTime
		err := tx.QueryRowContext(ctx, `
			SELECT sender_id, COALESCE(ciphertext, ''), COALESCE(ephemeral_key, ''), COALESCE(nonce, ''),
			       deleted_for_all, COALESCE(is_view_once, FALSE), expires_at
			FROM messages
			WHERE id = $1 AND conversation_id = $2
			FOR UPDATE
		`, msgID, convID).Scan(&senderID, &oldCiphertext, &oldEphem, &oldNonce, &deletedForAll, &isViewOnce, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMessageNotFound
		}
		if err != nil {
			return fmt.Errorf("messaging.EditMessage: %w", err)
		}

		if senderID != callerID {
			return ErrCannotEdit
		}
		if isViewOnce {
			return ErrCannotEditViewOnce
		}
		if deletedForAll {
			return ErrMessageDeleted
		}
		if expiresAt.Valid && !expiresAt.Time.After(time.Now()) {
			return ErrMessageExpired
		}

		// Record revision history
		_, err = tx.ExecContext(ctx, `
			INSERT INTO message_revisions (message_id, ciphertext, ephemeral_key, nonce)
			VALUES ($1, $2, $3, $4)
		`, msgID, oldCiphertext, oldEphem, oldNonce)
		if err != nil {
			return fmt.Errorf("messaging.EditMessage: record revision: %w", err)
		}

		err = tx.QueryRowContext(ctx, `
			UPDATE messages
			SET ciphertext = $1, ephemeral_key = $2, nonce = $3, is_edited = TRUE, edited_at = now()
			WHERE id = $4
			RETURNING id, conversation_id, sender_id, recipient_id, COALESCE(body, ''),
			          is_encrypted, COALESCE(ciphertext, ''), COALESCE(ephemeral_key, ''), COALESCE(nonce, ''),
			          reply_to_id, is_edited, edited_at, deleted_for_all, expires_at,
			          is_view_once, view_once_consumed_at, is_forwarded, COALESCE(forwarded_from_sender, ''),
			          created_at, delivered_at, read_at
		`, in.Ciphertext, in.EphemeralKey, in.Nonce, msgID).Scan(
			&m.ID, &m.ConversationID, &m.SenderID, &m.RecipientID, &m.Body,
			&m.IsEncrypted, &m.Ciphertext, &m.EphemeralKey, &m.Nonce,
			&m.ReplyToID, &m.IsEdited, &m.EditedAt, &m.DeletedForAll, &m.ExpiresAt,
			&m.IsViewOnce, &m.ViewOnceConsumedAt, &m.IsForwarded, &m.ForwardedFromSender,
			&m.CreatedAt, &m.DeliveredAt, &m.ReadAt,
		)
		if err != nil {
			return fmt.Errorf("messaging.EditMessage: update: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	participants, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(participants) > 0 {
		s.hub.SendToUsers(participants, Event{
			Type:    EventMessageEdited,
			Payload: m,
		})
	}

	return &m, nil
}

func lockConversationAndVerifyParticipantTx(ctx context.Context, tx *sql.Tx, callerID, convID uuid.UUID, checkBlock bool) error {
	var isGroup bool
	var partA, partB *uuid.UUID
	err := tx.QueryRowContext(ctx, `
		SELECT is_group, participant_a, participant_b
		FROM conversations
		WHERE id = $1
		FOR SHARE
	`, convID).Scan(&isGroup, &partA, &partB)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConversationNotFound
	}
	if err != nil {
		return fmt.Errorf("lock conversation: %w", err)
	}

	var otherID *uuid.UUID
	if isGroup {
		var dummy int
		err := tx.QueryRowContext(ctx, `
			SELECT 1 FROM conversation_participants
			WHERE conversation_id = $1 AND user_id = $2
			FOR SHARE
		`, convID, callerID).Scan(&dummy)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotParticipant
		}
		if err != nil {
			return fmt.Errorf("verify group participant: %w", err)
		}
	} else {
		if partA != nil && *partA == callerID {
			otherID = partB
		} else if partB != nil && *partB == callerID {
			otherID = partA
		} else {
			return ErrNotParticipant
		}
		if checkBlock && otherID != nil {
			var blockedCount int
			if err := tx.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM blocked_users
				WHERE (blocker_id = $1 AND blocked_id = $2)
				   OR (blocker_id = $2 AND blocked_id = $1)
			`, callerID, *otherID).Scan(&blockedCount); err != nil {
				return fmt.Errorf("check blocked: %w", err)
			}
			if blockedCount > 0 {
				return ErrUserBlocked
			}
		}
	}
	return nil
}

// DeleteMessage deletes a message for the calling user ("me") or for all participants ("everyone").
func (s *Service) DeleteMessage(ctx context.Context, callerID, convID, msgID uuid.UUID, scope string) error {
	if scope == "everyone" {
		if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
			if err := lockConversationAndVerifyParticipantTx(ctx, tx, callerID, convID, false); err != nil {
				return err
			}
			// Strict lock hierarchy: conversations(FOR SHARE) -> messages(FOR UPDATE) -> message_attachments -> files(sorted).
			var senderID uuid.UUID
			err := tx.QueryRowContext(ctx, `
				SELECT sender_id FROM messages WHERE id = $1 AND conversation_id = $2 FOR UPDATE
			`, msgID, convID).Scan(&senderID)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrMessageNotFound
			}
			if err != nil {
				return fmt.Errorf("messaging.DeleteMessage: lock message: %w", err)
			}
			if senderID != callerID {
				return ErrCannotDelete
			}

			// 1. Collect attached files before removing junction records
			var attachedFileIDs []uuid.UUID
			rows, qErr := tx.QueryContext(ctx, `
				SELECT file_id FROM message_attachments WHERE message_id = $1
			`, msgID)
			if qErr != nil && !strings.Contains(qErr.Error(), "does not exist") {
				return fmt.Errorf("messaging.DeleteMessage: query attachments: %w", qErr)
			}
			if qErr == nil {
				for rows.Next() {
					var fID uuid.UUID
					if err := rows.Scan(&fID); err != nil {
						rows.Close()
						return fmt.Errorf("messaging.DeleteMessage: scan attachment: %w", err)
					}
					attachedFileIDs = append(attachedFileIDs, fID)
				}
				if err := rows.Err(); err != nil {
					rows.Close()
					return fmt.Errorf("messaging.DeleteMessage: iterate attachments: %w", err)
				}
				rows.Close()
			}

			// 2. Remove message attachment associations
			_, err = tx.ExecContext(ctx, `DELETE FROM message_attachments WHERE message_id = $1`, msgID)
			if err != nil && !strings.Contains(err.Error(), "does not exist") {
				return fmt.Errorf("messaging.DeleteMessage: delete attachments: %w", err)
			}

			// 3. Mark message deleted for all and scrub encrypted metadata
			_, err = tx.ExecContext(ctx, `
				UPDATE messages
				SET deleted_for_all = TRUE, ciphertext = '', body = '', ephemeral_key = '', nonce = '',
				    is_edited = FALSE, edited_at = NULL, is_forwarded = FALSE, forwarded_from_sender = '', is_view_once = FALSE
				WHERE id = $1
			`, msgID)
			if err != nil {
				return fmt.Errorf("messaging.DeleteMessage: delete everyone: %w", err)
			}

			// 3b. Purge all historical edit revisions, pins, and reactions for this message
			if _, err := tx.ExecContext(ctx, `DELETE FROM message_revisions WHERE message_id = $1`, msgID); err != nil {
				return fmt.Errorf("messaging.DeleteMessage: purge revisions: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM pinned_messages WHERE message_id = $1`, msgID); err != nil {
				return fmt.Errorf("messaging.DeleteMessage: purge pins: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM message_reactions WHERE message_id = $1`, msgID); err != nil {
				return fmt.Errorf("messaging.DeleteMessage: purge reactions: %w", err)
			}

			// 4. Lock file rows in deterministic order, then safely queue unreferenced files
			return queueUnreferencedFilesTx(ctx, tx, attachedFileIDs, nil)
		}); err != nil {
			return err
		}

		participants, _ := s.GetConversationParticipants(ctx, convID)
		if s.hub != nil && len(participants) > 0 {
			s.hub.SendToUsers(participants, Event{
				Type: EventMessageDeleted,
				Payload: map[string]any{
					"conversation_id": convID,
					"message_id":      msgID,
					"scope":           "everyone",
				},
			})
		}
		return nil
	}

	// Scope: "me" (local deletion)
	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := lockConversationAndVerifyParticipantTx(ctx, tx, callerID, convID, false); err != nil {
			return err
		}
		// Lock message row first so concurrent local deletions serialize before checking
		// remainingParticipants and follow conversations -> messages -> message_attachments -> files(sorted).
		var dummy int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM messages WHERE id = $1 AND conversation_id = $2 FOR UPDATE`, msgID, convID).Scan(&dummy)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMessageNotFound
		}
		if err != nil {
			return fmt.Errorf("messaging.DeleteMessage: lock message: %w", err)
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO deleted_messages_for_user (user_id, message_id)
			VALUES ($1, $2)
			ON CONFLICT (user_id, message_id) DO NOTHING
		`, callerID, msgID)
		if err != nil {
			return fmt.Errorf("messaging.DeleteMessage: delete me: %w", err)
		}

		// Check if all conversation participants have now deleted this message locally
		var remainingParticipants int
		err = tx.QueryRowContext(ctx, `
			SELECT COUNT(*)
			FROM (
				SELECT cp.user_id FROM conversation_participants cp WHERE cp.conversation_id = $1
				UNION
				SELECT participant_a AS user_id FROM conversations WHERE id = $1 AND NOT is_group
				UNION
				SELECT participant_b AS user_id FROM conversations WHERE id = $1 AND NOT is_group
			) p
			WHERE NOT EXISTS (
				SELECT 1 FROM deleted_messages_for_user d
				WHERE d.message_id = $2 AND d.user_id = p.user_id
			)
		`, convID, msgID).Scan(&remainingParticipants)
		if err != nil {
			return fmt.Errorf("messaging.DeleteMessage: count remaining participants: %w", err)
		}

		if remainingParticipants == 0 {
			var attachedFileIDs []uuid.UUID
			rows, qErr := tx.QueryContext(ctx, `
				SELECT file_id FROM message_attachments WHERE message_id = $1
			`, msgID)
			if qErr != nil && !strings.Contains(qErr.Error(), "does not exist") {
				return fmt.Errorf("messaging.DeleteMessage: query attachments: %w", qErr)
			}
			if qErr == nil {
				for rows.Next() {
					var fID uuid.UUID
					if err := rows.Scan(&fID); err != nil {
						rows.Close()
						return fmt.Errorf("messaging.DeleteMessage: scan attachment: %w", err)
					}
					attachedFileIDs = append(attachedFileIDs, fID)
				}
				if err := rows.Err(); err != nil {
					rows.Close()
					return fmt.Errorf("messaging.DeleteMessage: iterate attachments: %w", err)
				}
				rows.Close()
			}

			if _, err := tx.ExecContext(ctx, `DELETE FROM message_attachments WHERE message_id = $1`, msgID); err != nil && !strings.Contains(err.Error(), "does not exist") {
				return fmt.Errorf("messaging.DeleteMessage: delete attachments: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM message_revisions WHERE message_id = $1`, msgID); err != nil {
				return fmt.Errorf("messaging.DeleteMessage: purge revisions: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM pinned_messages WHERE message_id = $1`, msgID); err != nil {
				return fmt.Errorf("messaging.DeleteMessage: purge pins: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM message_reactions WHERE message_id = $1`, msgID); err != nil {
				return fmt.Errorf("messaging.DeleteMessage: purge reactions: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE messages
				SET deleted_for_all = TRUE, ciphertext = '', body = '', ephemeral_key = '', nonce = '',
				    is_edited = FALSE, edited_at = NULL, is_forwarded = FALSE, forwarded_from_sender = '', is_view_once = FALSE
				WHERE id = $1
			`, msgID); err != nil {
				return fmt.Errorf("messaging.DeleteMessage: scrub exhausted message: %w", err)
			}

			if err := queueUnreferencedFilesTx(ctx, tx, attachedFileIDs, nil); err != nil {
				return err
			}
		}

		return nil
	}); err != nil {
		return err
	}

	if s.hub != nil {
		s.hub.SendToUsers([]uuid.UUID{callerID}, Event{
			Type: EventMessageDeleted,
			Payload: map[string]any{
				"conversation_id": convID,
				"message_id":      msgID,
				"scope":           "me",
			},
		})
	}

	return nil
}

// AddReaction adds or updates an emoji reaction on an active, non-deleted message.
func (s *Service) AddReaction(ctx context.Context, callerID, convID, msgID uuid.UUID, reaction string) error {
	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := lockConversationAndVerifyParticipantTx(ctx, tx, callerID, convID, true); err != nil {
			return err
		}
		var msgConvID uuid.UUID
		err := tx.QueryRowContext(ctx, `
			SELECT conversation_id FROM messages
			WHERE id = $1
			  AND conversation_id = $2
			  AND deleted_for_all = FALSE
			  AND (expires_at IS NULL OR expires_at > now())
			  AND NOT EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = messages.id AND d.user_id = $3)
			FOR SHARE
		`, msgID, convID, callerID).Scan(&msgConvID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMessageNotFound
		}
		if err != nil {
			return fmt.Errorf("messaging.AddReaction: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO message_reactions (message_id, user_id, reaction)
			VALUES ($1, $2, $3)
			ON CONFLICT (message_id, user_id, reaction) DO NOTHING
		`, msgID, callerID, reaction); err != nil {
			return fmt.Errorf("messaging.AddReaction: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	participants, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(participants) > 0 {
		s.hub.SendToUsers(participants, Event{
			Type: EventReactionAdded,
			Payload: map[string]any{
				"conversation_id": convID,
				"message_id":      msgID,
				"user_id":         callerID,
				"reaction":        reaction,
			},
		})
	}

	return nil
}

// RemoveReaction removes an emoji reaction from a message.
func (s *Service) RemoveReaction(ctx context.Context, callerID, convID, msgID uuid.UUID, reaction string) error {
	var deleted bool
	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := lockConversationAndVerifyParticipantTx(ctx, tx, callerID, convID, true); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			DELETE FROM message_reactions
			WHERE message_id = $1 AND user_id = $2 AND reaction = $3
			  AND EXISTS (
				SELECT 1 FROM messages m
				WHERE m.id = message_reactions.message_id AND m.conversation_id = $4
			  )
		`, msgID, callerID, reaction, convID)
		if err != nil {
			return fmt.Errorf("messaging.RemoveReaction: %w", err)
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("messaging.RemoveReaction: rows affected: %w", err)
		}
		deleted = rows > 0
		return nil
	}); err != nil {
		return err
	}

	if deleted {
		participants, _ := s.GetConversationParticipants(ctx, convID)
		if s.hub != nil && len(participants) > 0 {
			s.hub.SendToUsers(participants, Event{
				Type: EventReactionRemoved,
				Payload: map[string]any{
					"conversation_id": convID,
					"message_id":      msgID,
					"user_id":         callerID,
					"reaction":        reaction,
				},
			})
		}
	}

	return nil
}

// PinMessage pins an active, non-deleted message in a conversation.
func (s *Service) PinMessage(ctx context.Context, callerID, convID, msgID uuid.UUID) error {
	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := lockConversationAndVerifyParticipantTx(ctx, tx, callerID, convID, true); err != nil {
			return err
		}
		var msgConvID uuid.UUID
		err := tx.QueryRowContext(ctx, `
			SELECT conversation_id FROM messages
			WHERE id = $1
			  AND conversation_id = $2
			  AND deleted_for_all = FALSE
			  AND (expires_at IS NULL OR expires_at > now())
			  AND NOT EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = messages.id AND d.user_id = $3)
			FOR SHARE
		`, msgID, convID, callerID).Scan(&msgConvID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMessageNotFound
		}
		if err != nil {
			return fmt.Errorf("messaging.PinMessage: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO pinned_messages (conversation_id, message_id, pinned_by)
			VALUES ($1, $2, $3)
			ON CONFLICT (conversation_id, message_id) DO UPDATE SET pinned_at = now()
		`, convID, msgID, callerID); err != nil {
			return fmt.Errorf("messaging.PinMessage: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	participants, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(participants) > 0 {
		s.hub.SendToUsers(participants, Event{
			Type: EventPinnedUpdated,
			Payload: map[string]any{
				"conversation_id": convID,
				"message_id":      msgID,
				"action":          "pinned",
				"pinned_by":       callerID,
			},
		})
	}

	return nil
}

// UnpinMessage unpins a message in a conversation.
func (s *Service) UnpinMessage(ctx context.Context, callerID, convID, msgID uuid.UUID) error {
	var unpinned bool
	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := lockConversationAndVerifyParticipantTx(ctx, tx, callerID, convID, true); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			DELETE FROM pinned_messages WHERE conversation_id = $1 AND message_id = $2
		`, convID, msgID)
		if err != nil {
			return fmt.Errorf("messaging.UnpinMessage: %w", err)
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("messaging.UnpinMessage: rows affected: %w", err)
		}
		unpinned = rows > 0
		return nil
	}); err != nil {
		return err
	}

	if unpinned {
		participants, _ := s.GetConversationParticipants(ctx, convID)
		if s.hub != nil && len(participants) > 0 {
			s.hub.SendToUsers(participants, Event{
				Type: EventPinnedUpdated,
				Payload: map[string]any{
					"conversation_id": convID,
					"message_id":      msgID,
					"action":          "unpinned",
				},
			})
		}
	}

	return nil
}

// GetPinnedMessages returns all pinned messages for a conversation.
func (s *Service) GetPinnedMessages(ctx context.Context, callerID, convID uuid.UUID) ([]Message, error) {
	if err := s.assertParticipant(ctx, callerID, convID); err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT m.id, m.conversation_id, m.sender_id, m.recipient_id, COALESCE(m.body, ''),
		       m.is_encrypted, COALESCE(m.ciphertext, ''), COALESCE(m.ephemeral_key, ''), COALESCE(m.nonce, ''),
		       m.reply_to_id, m.is_edited, m.edited_at, m.deleted_for_all, m.expires_at,
		       m.is_view_once, m.view_once_consumed_at, m.is_forwarded, COALESCE(m.forwarded_from_sender, ''),
		       m.created_at, m.delivered_at, m.read_at
		FROM pinned_messages pm
		JOIN messages m ON m.id = pm.message_id
		WHERE pm.conversation_id = $1
		  AND m.deleted_for_all = FALSE
		  AND (m.expires_at IS NULL OR m.expires_at > now())
		  AND NOT EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = m.id AND d.user_id = $2)
		ORDER BY pm.pinned_at DESC
	`, convID, callerID)
	if err != nil {
		return nil, fmt.Errorf("messaging.GetPinnedMessages: %w", err)
	}
	defer rows.Close()

	var msgs []Message
	for rows.Next() {
		var m Message
		if err := rows.Scan(
			&m.ID, &m.ConversationID, &m.SenderID, &m.RecipientID, &m.Body,
			&m.IsEncrypted, &m.Ciphertext, &m.EphemeralKey, &m.Nonce,
			&m.ReplyToID, &m.IsEdited, &m.EditedAt, &m.DeletedForAll, &m.ExpiresAt,
			&m.IsViewOnce, &m.ViewOnceConsumedAt, &m.IsForwarded, &m.ForwardedFromSender,
			&m.CreatedAt, &m.DeliveredAt, &m.ReadAt,
		); err == nil {
			m.IsPinned = true
			msgs = append(msgs, m)
		}
	}
	return msgs, rows.Err()
}

// SetDisappearingDuration updates the disappearing messages duration for a conversation atomically.
func (s *Service) SetDisappearingDuration(ctx context.Context, callerID, convID uuid.UUID, durationSeconds int) error {
	if durationSeconds < 0 {
		durationSeconds = 0
	}

	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		var isGroup bool
		if err := tx.QueryRowContext(ctx, `SELECT is_group FROM conversations WHERE id = $1 FOR UPDATE`, convID).Scan(&isGroup); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrConversationNotFound
			}
			return fmt.Errorf("messaging.SetDisappearingDuration: lock conv: %w", err)
		}
		if err := lockConversationAndVerifyParticipantTx(ctx, tx, callerID, convID, true); err != nil {
			return err
		}
		if isGroup {
			var role string
			err := tx.QueryRowContext(ctx, `
				SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2 FOR SHARE
			`, convID, callerID).Scan(&role)
			if err != nil || (role != "owner" && role != "admin") {
				return ErrUnauthorizedAction
			}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE conversations SET disappearing_duration = $1 WHERE id = $2
		`, durationSeconds, convID); err != nil {
			return fmt.Errorf("messaging.SetDisappearingDuration: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	participants, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(participants) > 0 {
		s.hub.SendToUsers(participants, Event{
			Type: EventSettingsUpdated,
			Payload: map[string]any{
				"conversation_id":       convID,
				"disappearing_duration": durationSeconds,
			},
		})
	}

	return nil
}

// SetConversationArchived sets whether a conversation is archived for the caller.
func (s *Service) SetConversationArchived(ctx context.Context, callerID, convID uuid.UUID, archived bool) error {
	if err := s.assertParticipant(ctx, callerID, convID); err != nil {
		return err
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO user_conversation_states (user_id, conversation_id, is_archived, updated_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (user_id, conversation_id)
		DO UPDATE SET is_archived = EXCLUDED.is_archived, updated_at = now()
	`, callerID, convID, archived)
	if err != nil {
		return fmt.Errorf("messaging.SetConversationArchived: %w", err)
	}

	if s.hub != nil {
		s.hub.SendToUsers([]uuid.UUID{callerID}, Event{
			Type: EventConversationArchived,
			Payload: map[string]any{
				"conversation_id": convID,
				"is_archived":     archived,
			},
		})
	}

	return nil
}

// ─── Chat Folders ─────────────────────────────────────────────────────────────

// ListFolders lists all custom chat folders for a user.
func (s *Service) ListFolders(ctx context.Context, userID uuid.UUID) ([]Folder, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT f.id, f.user_id, f.name, f.icon, f.position, f.created_at,
		       COALESCE(array_agg(fc.conversation_id) FILTER (WHERE fc.conversation_id IS NOT NULL), '{}') AS conv_ids
		FROM user_chat_folders f
		LEFT JOIN chat_folder_conversations fc ON fc.folder_id = f.id
		WHERE f.user_id = $1
		GROUP BY f.id, f.user_id, f.name, f.icon, f.position, f.created_at
		ORDER BY f.position ASC, f.created_at ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("messaging.ListFolders: %w", err)
	}
	defer rows.Close()

	var folders []Folder
	for rows.Next() {
		var f Folder
		var ids []uuid.UUID
		err := rows.Scan(&f.ID, &f.UserID, &f.Name, &f.Icon, &f.Position, &f.CreatedAt, pq.Array(&ids))
		if err != nil {
			return nil, fmt.Errorf("messaging.ListFolders: scan: %w", err)
		}
		f.ConversationIDs = ids
		folders = append(folders, f)
	}
	return folders, rows.Err()
}

func verifyFolderConversationsTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, convIDs []uuid.UUID) ([]uuid.UUID, error) {
	unique := files.UniqueSortedUUIDs(convIDs...)
	if len(unique) == 0 {
		return nil, nil
	}
	var allowedCount int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM conversations c
		WHERE c.id = ANY($1)
		  AND (
			(NOT c.is_group AND (c.participant_a = $2 OR c.participant_b = $2))
			OR (c.is_group AND EXISTS (
				SELECT 1 FROM conversation_participants cp WHERE cp.conversation_id = c.id AND cp.user_id = $2
			))
		  )
	`, pq.Array(unique), userID).Scan(&allowedCount); err != nil {
		return nil, fmt.Errorf("messaging.verifyFolderConversations: %w", err)
	}
	if allowedCount != len(unique) {
		return nil, ErrNotParticipant
	}
	return unique, nil
}

// CreateFolder creates a new custom chat folder and associates conversations with it.
func (s *Service) CreateFolder(ctx context.Context, userID uuid.UUID, name, icon string, convIDs []uuid.UUID) (*Folder, error) {
	if icon == "" {
		icon = "folder"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	validConvIDs, err := verifyFolderConversationsTx(ctx, tx, userID, convIDs)
	if err != nil {
		return nil, err
	}

	var folderID uuid.UUID
	var createdAt time.Time
	err = tx.QueryRowContext(ctx, `
		INSERT INTO user_chat_folders (user_id, name, icon, position)
		VALUES ($1, $2, $3, (SELECT COALESCE(MAX(position), 0) + 1 FROM user_chat_folders WHERE user_id = $1))
		RETURNING id, created_at
	`, userID, name, icon).Scan(&folderID, &createdAt)
	if err != nil {
		return nil, fmt.Errorf("messaging.CreateFolder: %w", err)
	}

	for _, cid := range validConvIDs {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO chat_folder_conversations (folder_id, conversation_id)
			VALUES ($1, $2)
			ON CONFLICT DO NOTHING
		`, folderID, cid)
		if err != nil {
			return nil, fmt.Errorf("messaging.CreateFolder: attach conv: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &Folder{
		ID:              folderID,
		UserID:          userID,
		Name:            name,
		Icon:            icon,
		ConversationIDs: validConvIDs,
		CreatedAt:       createdAt,
	}, nil
}

// UpdateFolder updates folder name, icon, and assigned conversations.
func (s *Service) UpdateFolder(ctx context.Context, userID, folderID uuid.UUID, name, icon string, convIDs []uuid.UUID) (*Folder, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	validConvIDs, err := verifyFolderConversationsTx(ctx, tx, userID, convIDs)
	if err != nil {
		return nil, err
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE user_chat_folders
		SET name = $1, icon = $2
		WHERE id = $3 AND user_id = $4
	`, name, icon, folderID, userID)
	if err != nil {
		return nil, fmt.Errorf("messaging.UpdateFolder: %w", err)
	}
	ra, _ := res.RowsAffected()
	if ra == 0 {
		return nil, ErrFolderNotFound
	}

	_, err = tx.ExecContext(ctx, `
		DELETE FROM chat_folder_conversations WHERE folder_id = $1
	`, folderID)
	if err != nil {
		return nil, err
	}

	for _, cid := range validConvIDs {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO chat_folder_conversations (folder_id, conversation_id)
			VALUES ($1, $2)
			ON CONFLICT DO NOTHING
		`, folderID, cid)
		if err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &Folder{
		ID:              folderID,
		UserID:          userID,
		Name:            name,
		Icon:            icon,
		ConversationIDs: validConvIDs,
	}, nil
}

// DeleteFolder deletes a custom chat folder.
func (s *Service) DeleteFolder(ctx context.Context, userID, folderID uuid.UUID) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM user_chat_folders WHERE id = $1 AND user_id = $2
	`, folderID, userID)
	if err != nil {
		return fmt.Errorf("messaging.DeleteFolder: %w", err)
	}
	ra, _ := res.RowsAffected()
	if ra == 0 {
		return ErrFolderNotFound
	}
	return nil
}

// MarkRead marks all unread messages in a conversation as read.
func (s *Service) MarkRead(ctx context.Context, callerID, convID uuid.UUID) error {
	if err := s.assertParticipant(ctx, callerID, convID); err != nil {
		return err
	}

	_, err := s.db.ExecContext(ctx, `
		UPDATE messages
		SET read_at = now()
		WHERE conversation_id = $1
		  AND sender_id <> $2
		  AND read_at IS NULL
	`, convID, callerID)
	if err != nil {
		return fmt.Errorf("messaging.MarkRead: %w", err)
	}

	participants, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(participants) > 0 {
		s.hub.SendToUsers(participants, Event{
			Type: EventMessageRead,
			Payload: map[string]any{
				"conversation_id": convID,
				"read_by":         callerID,
			},
		})
	}
	return nil
}

// GetConversationParticipants returns the user IDs of all participants in a conversation.
func (s *Service) GetConversationParticipants(ctx context.Context, convID uuid.UUID) ([]uuid.UUID, error) {
	var isGroup bool
	var a, b *uuid.UUID
	err := s.db.QueryRowContext(ctx, `
		SELECT is_group, participant_a, participant_b
		FROM conversations
		WHERE id = $1
	`, convID).Scan(&isGroup, &a, &b)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrConversationNotFound
		}
		return nil, fmt.Errorf("messaging: query participants: %w", err)
	}

	if isGroup {
		rows, err := s.db.QueryContext(ctx, `
			SELECT user_id FROM conversation_participants WHERE conversation_id = $1
		`, convID)
		if err != nil {
			return nil, fmt.Errorf("messaging: query group participants: %w", err)
		}
		defer rows.Close()
		var parts []uuid.UUID
		for rows.Next() {
			var u uuid.UUID
			if err := rows.Scan(&u); err == nil {
				parts = append(parts, u)
			}
		}
		return parts, rows.Err()
	}

	if a != nil && b != nil {
		return []uuid.UUID{*a, *b}, nil
	}
	return nil, nil
}

// ─── Internal helpers ─────────────────────────────────────────────────────────

func (s *Service) assertParticipant(ctx context.Context, userID, convID uuid.UUID) error {
	var exists bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM conversations
			WHERE id = $1 AND (
				(is_group = FALSE AND (participant_a = $2 OR participant_b = $2))
				OR (is_group = TRUE AND EXISTS (
					SELECT 1 FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2
				))
			)
		)
	`, convID, userID).Scan(&exists)
	if err != nil {
		return fmt.Errorf("assertParticipant: %w", err)
	}
	if !exists {
		return ErrNotParticipant
	}
	return nil
}

func (s *Service) getConversation(ctx context.Context, convID, callerID uuid.UUID) (*Conversation, error) {
	var conv Conversation
	var a, b *uuid.UUID
	var creatorID, groupAvatarFileID *uuid.UUID
	var myRole sql.NullString

	err := s.db.QueryRowContext(ctx, `
		SELECT
			c.id, c.is_group, COALESCE(c.title, ''), COALESCE(c.disappearing_duration, 0),
			c.participant_a, c.participant_b,
			COALESCE(ucs.is_archived, FALSE),
			c.created_at,
			COALESCE(c.description, ''),
			c.avatar_file_id,
			COALESCE(c.is_public, FALSE),
			COALESCE(c.member_limit, 200),
			c.creator_id,
			CASE WHEN c.is_group THEN (SELECT COUNT(*) FROM conversation_participants WHERE conversation_id = c.id) ELSE 2 END,
			(SELECT role FROM conversation_participants WHERE conversation_id = c.id AND user_id = $2)
		FROM conversations c
		LEFT JOIN user_conversation_states ucs ON ucs.conversation_id = c.id AND ucs.user_id = $2
		WHERE c.id = $1
	`, convID, callerID).Scan(
		&conv.ID, &conv.IsGroup, &conv.Title, &conv.DisappearingDuration,
		&a, &b, &conv.IsArchived, &conv.CreatedAt,
		&conv.Description, &groupAvatarFileID, &conv.IsPublic, &conv.MemberLimit,
		&creatorID, &conv.MemberCount, &myRole,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrConversationNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("messaging.getConversation: %w", err)
	}

	conv.CreatorID = creatorID
	conv.AvatarFileID = groupAvatarFileID
	if myRole.Valid {
		conv.MyRole = myRole.String
	}

	if !conv.IsGroup && a != nil && b != nil {
		otherID := *a
		if *a == callerID {
			otherID = *b
		}
		var otherAvatarFileID *uuid.UUID
		_ = s.db.QueryRowContext(ctx, `
			SELECT id, username, display_name, avatar_file_id FROM users WHERE id = $1
		`, otherID).Scan(&conv.OtherUser.ID, &conv.OtherUser.Username, &conv.OtherUser.DisplayName, &otherAvatarFileID)
		if otherAvatarFileID != nil {
			conv.OtherUser.AvatarFileID = otherAvatarFileID
			conv.OtherUser.AvatarURL = fmt.Sprintf("/api/v1/files/%s", otherAvatarFileID.String())
		}
	} else if conv.IsGroup {
		conv.OtherUser.DisplayName = conv.Title
		conv.OtherUser.Username = conv.Title
		if groupAvatarFileID != nil {
			conv.AvatarURL = fmt.Sprintf("/api/v1/files/%s", groupAvatarFileID.String())
			conv.OtherUser.AvatarFileID = groupAvatarFileID
			conv.OtherUser.AvatarURL = conv.AvatarURL
		}
	}

	conv.LastMessage = s.getLastMessage(ctx, callerID, convID)
	return &conv, nil
}

// ─── Group Chat Management ───────────────────────────────────────────────────

// GetGroupMembers returns all members and their roles for a group conversation.
func (s *Service) GetGroupMembers(ctx context.Context, convID, callerID uuid.UUID) ([]GroupMember, error) {
	var isGroup, isPublic bool
	err := s.db.QueryRowContext(ctx, `
		SELECT is_group, is_public FROM conversations WHERE id = $1
	`, convID).Scan(&isGroup, &isPublic)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrConversationNotFound
		}
		return nil, fmt.Errorf("GetGroupMembers: query conv: %w", err)
	}
	if !isGroup {
		return nil, ErrNotGroup
	}

	if !isPublic {
		if err := s.assertParticipant(ctx, callerID, convID); err != nil {
			return nil, err
		}
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT u.id, u.username, u.display_name, COALESCE(u.tagline, ''), u.avatar_file_id, cp.role, cp.joined_at
		FROM conversation_participants cp
		JOIN users u ON u.id = cp.user_id
		WHERE cp.conversation_id = $1
		ORDER BY CASE cp.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, cp.joined_at ASC
	`, convID)
	if err != nil {
		return nil, fmt.Errorf("GetGroupMembers: query members: %w", err)
	}
	defer rows.Close()

	var members []GroupMember
	for rows.Next() {
		var m GroupMember
		if err := rows.Scan(&m.ID, &m.Username, &m.DisplayName, &m.Tagline, &m.AvatarFileID, &m.Role, &m.JoinedAt); err != nil {
			return nil, fmt.Errorf("GetGroupMembers: scan: %w", err)
		}
		if m.AvatarFileID != nil {
			m.AvatarURL = fmt.Sprintf("/api/v1/files/%s", m.AvatarFileID.String())
		}
		members = append(members, m)
	}
	return members, rows.Err()
}

// AddParticipantsToGroup adds one or more participants to an existing group.
func (s *Service) AddParticipantsToGroup(ctx context.Context, convID, callerID uuid.UUID, userIDs []uuid.UUID) ([]GroupMember, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("AddParticipants: begin tx: %w", err)
	}
	defer tx.Rollback()

	var isGroup bool
	var memberLimit int
	err = tx.QueryRowContext(ctx, `
		SELECT is_group, COALESCE(member_limit, 200) FROM conversations WHERE id = $1 FOR UPDATE
	`, convID).Scan(&isGroup, &memberLimit)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrConversationNotFound
		}
		return nil, fmt.Errorf("AddParticipants: query conv: %w", err)
	}
	if !isGroup {
		return nil, ErrNotGroup
	}

	var callerRole string
	err = tx.QueryRowContext(ctx, `
		SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2
	`, convID, callerID).Scan(&callerRole)
	if err != nil || (callerRole != "owner" && callerRole != "admin") {
		return nil, ErrUnauthorizedAction
	}

	var currentCount int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM conversation_participants WHERE conversation_id = $1`, convID).Scan(&currentCount)
	if err != nil {
		return nil, fmt.Errorf("AddParticipants: count members: %w", err)
	}
	if currentCount >= memberLimit {
		return nil, ErrGroupFull
	}

	var addedIDs []uuid.UUID
	for _, uid := range userIDs {
		if uid == uuid.Nil || uid == callerID {
			continue
		}
		if currentCount >= memberLimit {
			break
		}
		var active bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND COALESCE(account_status, 'active') = 'active')
		`, uid).Scan(&active); err != nil {
			return nil, fmt.Errorf("AddParticipants: check active user: %w", err)
		}
		if !active {
			continue
		}

		var blockedCount int
		err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM blocked_users
			WHERE (blocker_id = $1 AND blocked_id = $2)
			   OR (blocker_id = $2 AND blocked_id = $1)
		`, callerID, uid).Scan(&blockedCount)
		if err != nil {
			return nil, fmt.Errorf("AddParticipants: check block: %w", err)
		}
		if blockedCount > 0 {
			continue
		}

		res, err := tx.ExecContext(ctx, `
			INSERT INTO conversation_participants (conversation_id, user_id, role)
			VALUES ($1, $2, 'member')
			ON CONFLICT (conversation_id, user_id) DO NOTHING
		`, convID, uid)
		if err != nil {
			return nil, fmt.Errorf("AddParticipants: insert member: %w", err)
		}
		if affected, _ := res.RowsAffected(); affected > 0 {
			addedIDs = append(addedIDs, uid)
			currentCount++
		}
	}

	if len(addedIDs) > 0 {
		if err := PublishParticipantInvalidationTx(ctx, tx, convID); err != nil {
			return nil, fmt.Errorf("AddParticipants: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("AddParticipants: commit: %w", err)
	}

	if len(addedIDs) > 0 {
		s.invalidateLocalParticipantCache(convID)
	}

	if len(addedIDs) == 0 {
		return []GroupMember{}, nil
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT u.id, u.username, u.display_name, COALESCE(u.tagline, ''), u.avatar_file_id, cp.role, cp.joined_at
		FROM conversation_participants cp
		JOIN users u ON u.id = cp.user_id
		WHERE cp.conversation_id = $1 AND u.id = ANY($2)
	`, convID, pq.Array(addedIDs))
	if err != nil {
		return nil, fmt.Errorf("AddParticipants: query added: %w", err)
	}
	defer rows.Close()

	var addedMembers []GroupMember
	for rows.Next() {
		var m GroupMember
		if err := rows.Scan(&m.ID, &m.Username, &m.DisplayName, &m.Tagline, &m.AvatarFileID, &m.Role, &m.JoinedAt); err == nil {
			if m.AvatarFileID != nil {
				m.AvatarURL = fmt.Sprintf("/api/v1/files/%s", m.AvatarFileID.String())
			}
			addedMembers = append(addedMembers, m)
		}
	}

	allParts, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(allParts) > 0 {
		s.hub.SendToUsers(allParts, Event{
			Type: EventGroupMemberAdded,
			Payload: map[string]any{
				"conversation_id": convID,
				"members":         addedMembers,
				"added_by":        callerID,
			},
		})
	}

	return addedMembers, nil
}

// RemoveParticipantFromGroup removes a user from the group atomically under conversation FOR UPDATE lock.
func (s *Service) RemoveParticipantFromGroup(ctx context.Context, convID, callerID, targetUserID uuid.UUID) error {
	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		var isGroup bool
		err := tx.QueryRowContext(ctx, `SELECT is_group FROM conversations WHERE id = $1 FOR UPDATE`, convID).Scan(&isGroup)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrConversationNotFound
			}
			return fmt.Errorf("RemoveParticipant: %w", err)
		}
		if !isGroup {
			return ErrNotGroup
		}

		var callerRole, targetRole string
		err = tx.QueryRowContext(ctx, `
			SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2 FOR UPDATE
		`, convID, callerID).Scan(&callerRole)
		if err != nil {
			return ErrUnauthorizedAction
		}

		err = tx.QueryRowContext(ctx, `
			SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2 FOR UPDATE
		`, convID, targetUserID).Scan(&targetRole)
		if err != nil {
			return errors.New("target user is not a participant")
		}

		if targetRole == "owner" {
			return ErrCannotRemoveOwner
		}

		if callerRole != "owner" && callerRole != "admin" {
			return ErrUnauthorizedAction
		}

		if callerRole == "admin" && (targetRole == "admin" || targetRole == "owner") {
			return ErrUnauthorizedAction
		}

		if _, err := tx.ExecContext(ctx, `
			DELETE FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2
		`, convID, targetUserID); err != nil {
			return fmt.Errorf("RemoveParticipant: delete: %w", err)
		}
		if err := PublishParticipantInvalidationTx(ctx, tx, convID); err != nil {
			return fmt.Errorf("RemoveParticipant: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	s.invalidateLocalParticipantCache(convID)

	allParts, _ := s.GetConversationParticipants(ctx, convID)
	notifyList := append(allParts, targetUserID)
	if s.hub != nil && len(notifyList) > 0 {
		s.hub.SendToUsers(notifyList, Event{
			Type: EventGroupMemberRemoved,
			Payload: map[string]any{
				"conversation_id": convID,
				"user_id":         targetUserID,
				"removed_by":      callerID,
			},
		})
	}

	return nil
}

// LeaveGroup allows a user to leave a group conversation atomically under conversation FOR UPDATE lock.
func (s *Service) LeaveGroup(ctx context.Context, convID, callerID uuid.UUID) error {
	var emptyConvDeleted bool
	var promotedSuccessor uuid.UUID
	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		emptyConvDeleted = false
		promotedSuccessor = uuid.Nil
		var isGroup bool
		err := tx.QueryRowContext(ctx, `SELECT is_group FROM conversations WHERE id = $1 FOR UPDATE`, convID).Scan(&isGroup)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrConversationNotFound
			}
			return fmt.Errorf("LeaveGroup: %w", err)
		}
		if !isGroup {
			return ErrNotGroup
		}

		var callerRole string
		err = tx.QueryRowContext(ctx, `
			SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2 FOR UPDATE
		`, convID, callerID).Scan(&callerRole)
		if err != nil {
			return ErrNotParticipant
		}

		if callerRole == "owner" {
			var successorID uuid.UUID
			err := tx.QueryRowContext(ctx, `
				SELECT user_id FROM conversation_participants
				WHERE conversation_id = $1 AND user_id <> $2
				ORDER BY CASE role WHEN 'admin' THEN 1 ELSE 2 END, joined_at ASC
				LIMIT 1
				FOR UPDATE
			`, convID, callerID).Scan(&successorID)
			if err == nil {
				_, err = tx.ExecContext(ctx, `
					UPDATE conversation_participants SET role = 'owner' WHERE conversation_id = $1 AND user_id = $2
				`, convID, successorID)
				if err != nil {
					return fmt.Errorf("LeaveGroup: promote successor: %w", err)
				}
				_, err = tx.ExecContext(ctx, `
					UPDATE conversations SET creator_id = $1 WHERE id = $2
				`, successorID, convID)
				if err != nil {
					return fmt.Errorf("LeaveGroup: update conv creator: %w", err)
				}
				promotedSuccessor = successorID
			} else if errors.Is(err, sql.ErrNoRows) {
				// No successor; last member leaving -> lock conversation, messages, and candidate files
				// in global order before deleting the conversation and queuing unreferenced cleanup.
				if err := deleteConversationWithFileLocksTx(ctx, tx, convID, nil); err != nil {
					return fmt.Errorf("LeaveGroup: %w", err)
				}
				if err := PublishParticipantInvalidationTx(ctx, tx, convID); err != nil {
					return fmt.Errorf("LeaveGroup: %w", err)
				}
				emptyConvDeleted = true
				return nil
			} else {
				return fmt.Errorf("LeaveGroup: find successor: %w", err)
			}
		}

		delRes, err := tx.ExecContext(ctx, `
			DELETE FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2
		`, convID, callerID)
		if err != nil {
			return fmt.Errorf("LeaveGroup: delete member: %w", err)
		}
		if rows, err := delRes.RowsAffected(); err != nil || rows != 1 {
			return fmt.Errorf("LeaveGroup: delete member affected %d rows", rows)
		}
		if err := PublishParticipantInvalidationTx(ctx, tx, convID); err != nil {
			return fmt.Errorf("LeaveGroup: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	s.invalidateLocalParticipantCache(convID)
	if emptyConvDeleted {
		return nil
	}

	remParts, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(remParts) > 0 {
		s.hub.SendToUsers(remParts, Event{
			Type: EventGroupMemberLeft,
			Payload: map[string]any{
				"conversation_id": convID,
				"user_id":         callerID,
			},
		})
		if promotedSuccessor != uuid.Nil {
			s.hub.SendToUsers(remParts, Event{
				Type: EventGroupRoleUpdated,
				Payload: map[string]any{
					"conversation_id": convID,
					"user_id":         promotedSuccessor,
					"role":            "owner",
				},
			})
		}
	}

	return nil
}

// UpdateGroupMetadata updates group title, description, avatar, or public status.
func (s *Service) UpdateGroupMetadata(ctx context.Context, convID, callerID uuid.UUID, title, description *string, avatarFileID *uuid.UUID, isPublic *bool) (*Conversation, error) {
	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		// Lock conversation row first (conversations -> conversation_participants -> files lock order).
		var isGroup bool
		var oldAvatarID *uuid.UUID
		err := tx.QueryRowContext(ctx, `
			SELECT is_group, avatar_file_id FROM conversations WHERE id = $1 FOR UPDATE
		`, convID).Scan(&isGroup, &oldAvatarID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrConversationNotFound
			}
			return fmt.Errorf("UpdateGroupMetadata: lock conv: %w", err)
		}
		if !isGroup {
			return ErrNotGroup
		}

		// Verify live caller authorization inside the locked transaction so concurrent demotions/removals cannot commit.
		var callerRole string
		err = tx.QueryRowContext(ctx, `
			SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2 FOR UPDATE
		`, convID, callerID).Scan(&callerRole)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrUnauthorizedAction
			}
			return fmt.Errorf("UpdateGroupMetadata: check role: %w", err)
		}
		if callerRole != "owner" && callerRole != "admin" {
			return ErrUnauthorizedAction
		}

		var setClauses []string
		var args []any
		argIdx := 1

		if title != nil {
			cleanTitle := strings.TrimSpace(*title)
			if cleanTitle == "" {
				return errors.New("group title cannot be empty")
			}
			setClauses = append(setClauses, fmt.Sprintf("title = $%d", argIdx))
			args = append(args, cleanTitle)
			argIdx++
		}

		if description != nil {
			setClauses = append(setClauses, fmt.Sprintf("description = $%d", argIdx))
			args = append(args, strings.TrimSpace(*description))
			argIdx++
		}

		if avatarFileID != nil {
			if *avatarFileID == uuid.Nil {
				setClauses = append(setClauses, fmt.Sprintf("avatar_file_id = $%d", argIdx))
				args = append(args, nil)
			} else {
				setClauses = append(setClauses, fmt.Sprintf("avatar_file_id = $%d", argIdx))
				args = append(args, avatarFileID)
			}
			argIdx++
		}

		if isPublic != nil {
			setClauses = append(setClauses, fmt.Sprintf("is_public = $%d", argIdx))
			args = append(args, *isPublic)
			argIdx++
		}

		if len(setClauses) == 0 {
			return nil
		}

		if avatarFileID != nil && *avatarFileID != uuid.Nil {
			var toLock []uuid.UUID
			toLock = append(toLock, *avatarFileID)
			if oldAvatarID != nil && *oldAvatarID != uuid.Nil {
				toLock = append(toLock, *oldAvatarID)
			}
			if err := files.LockFilesForUpdate(ctx, tx, toLock...); err != nil {
				return err
			}

			if err := verifyGroupAvatarFileLockedTx(ctx, tx, callerID, *avatarFileID); err != nil {
				return err
			}
		}

		query := fmt.Sprintf("UPDATE conversations SET %s WHERE id = $%d", strings.Join(setClauses, ", "), argIdx)
		execArgs := append(append([]any(nil), args...), convID)
		if _, err := tx.ExecContext(ctx, query, execArgs...); err != nil {
			return fmt.Errorf("UpdateGroupMetadata: update: %w", err)
		}

		if avatarFileID != nil && *avatarFileID != uuid.Nil && oldAvatarID != nil && *oldAvatarID != uuid.Nil && *oldAvatarID != *avatarFileID {
			if err := queueUnreferencedFilesTx(ctx, tx, []uuid.UUID{*oldAvatarID}, nil); err != nil {
				return fmt.Errorf("UpdateGroupMetadata: cleanup old avatar: %w", err)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	conv, err := s.getConversation(ctx, convID, callerID)
	if err != nil {
		return nil, err
	}

	allParts, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(allParts) > 0 {
		s.hub.SendToUsers(allParts, Event{
			Type:    EventGroupUpdated,
			Payload: conv,
		})
	}

	return conv, nil
}

// UpdateParticipantRole updates a participant's role atomically (owner-only action).
func (s *Service) UpdateParticipantRole(ctx context.Context, convID, callerID, targetUserID uuid.UUID, newRole string) error {
	if newRole != "owner" && newRole != "admin" && newRole != "member" {
		return ErrInvalidRole
	}

	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		var isGroup bool
		var currentCreator *uuid.UUID
		err := tx.QueryRowContext(ctx, `
			SELECT is_group, creator_id FROM conversations WHERE id = $1 FOR UPDATE
		`, convID).Scan(&isGroup, &currentCreator)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrConversationNotFound
			}
			return fmt.Errorf("UpdateParticipantRole: lock conv: %w", err)
		}
		if !isGroup {
			return ErrNotGroup
		}

		var callerRole string
		err = tx.QueryRowContext(ctx, `
			SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2 FOR UPDATE
		`, convID, callerID).Scan(&callerRole)
		if err != nil || callerRole != "owner" {
			return ErrUnauthorizedAction
		}

		if newRole == "owner" {
			if callerID == targetUserID {
				return nil // Already owner
			}
		} else if callerID == targetUserID {
			return ErrUnauthorizedAction // Owner cannot self-demote and leave the group ownerless
		}
		if newRole == "owner" {

			var targetRole string
			err = tx.QueryRowContext(ctx, `
				SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2 FOR UPDATE
			`, convID, targetUserID).Scan(&targetRole)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrNotParticipant
				}
				return fmt.Errorf("UpdateParticipantRole: check target participant: %w", err)
			}

			targetRes, err := tx.ExecContext(ctx, `
				UPDATE conversation_participants SET role = 'owner' WHERE conversation_id = $1 AND user_id = $2
			`, convID, targetUserID)
			if err != nil {
				return fmt.Errorf("UpdateParticipantRole: promote target: %w", err)
			}
			targetRows, err := targetRes.RowsAffected()
			if err != nil || targetRows != 1 {
				return fmt.Errorf("UpdateParticipantRole: target promotion affected %d rows, expected 1", targetRows)
			}

			callerRes, err := tx.ExecContext(ctx, `
				UPDATE conversation_participants SET role = 'admin' WHERE conversation_id = $1 AND user_id = $2 AND role = 'owner'
			`, convID, callerID)
			if err != nil {
				return fmt.Errorf("UpdateParticipantRole: demote owner: %w", err)
			}
			callerRows, err := callerRes.RowsAffected()
			if err != nil || callerRows != 1 {
				return fmt.Errorf("UpdateParticipantRole: caller demotion affected %d rows, expected 1", callerRows)
			}

			convRes, err := tx.ExecContext(ctx, `
				UPDATE conversations SET creator_id = $1 WHERE id = $2
			`, targetUserID, convID)
			if err != nil {
				return fmt.Errorf("UpdateParticipantRole: update conv creator: %w", err)
			}
			convRows, err := convRes.RowsAffected()
			if err != nil || convRows != 1 {
				return fmt.Errorf("UpdateParticipantRole: update conv creator affected %d rows, expected 1", convRows)
			}

			var ownerCount int
			err = tx.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM conversation_participants WHERE conversation_id = $1 AND role = 'owner'
			`, convID).Scan(&ownerCount)
			if err != nil || ownerCount != 1 {
				return fmt.Errorf("UpdateParticipantRole: ownership invariant violation (owner count=%d)", ownerCount)
			}
			if err := PublishParticipantInvalidationTx(ctx, tx, convID); err != nil {
				return fmt.Errorf("UpdateParticipantRole: %w", err)
			}
			return nil
		}

		res, err := tx.ExecContext(ctx, `
			UPDATE conversation_participants SET role = $1 WHERE conversation_id = $2 AND user_id = $3
		`, newRole, convID, targetUserID)
		if err != nil {
			return fmt.Errorf("UpdateParticipantRole: update: %w", err)
		}
		rows, err := res.RowsAffected()
		if err != nil || rows == 0 {
			return ErrNotParticipant
		}
		if err := PublishParticipantInvalidationTx(ctx, tx, convID); err != nil {
			return fmt.Errorf("UpdateParticipantRole: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	s.invalidateLocalParticipantCache(convID)

	allParts, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(allParts) > 0 {
		s.hub.SendToUsers(allParts, Event{
			Type: EventGroupRoleUpdated,
			Payload: map[string]any{
				"conversation_id": convID,
				"user_id":         targetUserID,
				"role":            newRole,
			},
		})
		if newRole == "owner" {
			s.hub.SendToUsers(allParts, Event{
				Type: EventGroupRoleUpdated,
				Payload: map[string]any{
					"conversation_id": convID,
					"user_id":         callerID,
					"role":            "admin",
				},
			})
		}
	}

	return nil
}

// JoinPublicGroup allows an authenticated user to join a public group.
func (s *Service) JoinPublicGroup(ctx context.Context, convID, callerID uuid.UUID) (*Conversation, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("JoinPublicGroup: begin tx: %w", err)
	}
	defer tx.Rollback()

	var isGroup, isPublic bool
	var memberLimit int
	var creatorID *uuid.UUID
	err = tx.QueryRowContext(ctx, `
		SELECT is_group, is_public, COALESCE(member_limit, 200), creator_id
		FROM conversations
		WHERE id = $1
		FOR UPDATE
	`, convID).Scan(&isGroup, &isPublic, &memberLimit, &creatorID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrConversationNotFound
		}
		return nil, fmt.Errorf("JoinPublicGroup: %w", err)
	}
	if !isGroup || !isPublic {
		return nil, errors.New("group is not public or not found")
	}

	if creatorID != nil {
		var blockedCount int
		err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM blocked_users
			WHERE (blocker_id = $1 AND blocked_id = $2)
			   OR (blocker_id = $2 AND blocked_id = $1)
		`, callerID, *creatorID).Scan(&blockedCount)
		if err != nil {
			return nil, fmt.Errorf("JoinPublicGroup: check blocked: %w", err)
		}
		if blockedCount > 0 {
			return nil, ErrUserBlocked
		}
	}

	var currentCount int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM conversation_participants WHERE conversation_id = $1`, convID).Scan(&currentCount)
	if err != nil {
		return nil, fmt.Errorf("JoinPublicGroup: count members: %w", err)
	}
	if currentCount >= memberLimit {
		return nil, ErrGroupFull
	}

	res, err := tx.ExecContext(ctx, `
		INSERT INTO conversation_participants (conversation_id, user_id, role)
		VALUES ($1, $2, 'member')
		ON CONFLICT (conversation_id, user_id) DO NOTHING
	`, convID, callerID)
	if err != nil {
		return nil, fmt.Errorf("JoinPublicGroup: insert: %w", err)
	}
	if aff, _ := res.RowsAffected(); aff > 0 {
		if err := PublishParticipantInvalidationTx(ctx, tx, convID); err != nil {
			return nil, fmt.Errorf("JoinPublicGroup: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("JoinPublicGroup: commit: %w", err)
	}

	s.invalidateLocalParticipantCache(convID)

	conv, err := s.getConversation(ctx, convID, callerID)
	if err != nil {
		return nil, err
	}

	allParts, _ := s.GetConversationParticipants(ctx, convID)
	if s.hub != nil && len(allParts) > 0 {
		s.hub.SendToUsers(allParts, Event{
			Type: EventGroupMemberJoined,
			Payload: map[string]any{
				"conversation_id": convID,
				"user_id":         callerID,
			},
		})
	}

	return conv, nil
}

func (s *Service) getLastMessage(ctx context.Context, callerID, convID uuid.UUID) *Message {
	var m Message
	err := s.db.QueryRowContext(ctx, `
		SELECT id, conversation_id, sender_id, recipient_id, COALESCE(body, ''),
		       is_encrypted, COALESCE(ciphertext, ''), COALESCE(ephemeral_key, ''), COALESCE(nonce, ''),
		       reply_to_id, is_edited, edited_at, deleted_for_all, expires_at,
		       is_view_once, view_once_consumed_at, is_forwarded, COALESCE(forwarded_from_sender, ''),
		       created_at, delivered_at, read_at
		FROM messages
		WHERE conversation_id = $1
		  AND deleted_for_all = FALSE
		  AND (expires_at IS NULL OR expires_at > now())
		  AND NOT EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = messages.id AND d.user_id = $2)
		ORDER BY created_at DESC LIMIT 1
	`, convID, callerID).Scan(
		&m.ID, &m.ConversationID, &m.SenderID, &m.RecipientID, &m.Body,
		&m.IsEncrypted, &m.Ciphertext, &m.EphemeralKey, &m.Nonce,
		&m.ReplyToID, &m.IsEdited, &m.EditedAt, &m.DeletedForAll, &m.ExpiresAt,
		&m.IsViewOnce, &m.ViewOnceConsumedAt, &m.IsForwarded, &m.ForwardedFromSender,
		&m.CreatedAt, &m.DeliveredAt, &m.ReadAt,
	)
	if err != nil {
		return nil
	}
	return &m
}

// normalizedPair returns (a, b) such that a.String() < b.String() — ensures unique constraint works.
func normalizedPair(x, y uuid.UUID) (uuid.UUID, uuid.UUID) {
	if x.String() < y.String() {
		return x, y
	}
	return y, x
}

// DeleteConversation deletes an entire conversation and cascades cleanup to unreferenced attachments.
func (s *Service) DeleteConversation(ctx context.Context, callerID, convID uuid.UUID) error {
	var participants []uuid.UUID

	if err := files.RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		participants = participants[:0]
		var (
			isGroup      bool
			creatorID    *uuid.UUID
			partA, partB *uuid.UUID
			avatarFileID *uuid.UUID
		)
		err := tx.QueryRowContext(ctx, `
			SELECT is_group, creator_id, participant_a, participant_b, avatar_file_id
			FROM conversations
			WHERE id = $1
			FOR UPDATE
		`, convID).Scan(&isGroup, &creatorID, &partA, &partB, &avatarFileID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConversationNotFound
		}
		if err != nil {
			return fmt.Errorf("messaging.DeleteConversation: %w", err)
		}

		if isGroup {
			rows, err := tx.QueryContext(ctx, `
				SELECT user_id, role
				FROM conversation_participants
				WHERE conversation_id = $1
				ORDER BY user_id ASC
				FOR UPDATE
			`, convID)
			if err != nil {
				return fmt.Errorf("messaging.DeleteConversation: check role: %w", err)
			}
			var callerFound bool
			var callerRole string
			for rows.Next() {
				var uid uuid.UUID
				var role string
				if err := rows.Scan(&uid, &role); err != nil {
					rows.Close()
					return fmt.Errorf("messaging.DeleteConversation: scan participant: %w", err)
				}
				participants = append(participants, uid)
				if uid == callerID {
					callerFound = true
					callerRole = role
				}
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return fmt.Errorf("messaging.DeleteConversation: iterate participants: %w", err)
			}
			rows.Close()

			if !callerFound {
				return ErrNotParticipant
			}
			if callerRole != "owner" && callerRole != "admin" {
				return ErrCannotDelete
			}
		} else {
			if (partA == nil || *partA != callerID) && (partB == nil || *partB != callerID) {
				return ErrNotParticipant
			}
			if partA != nil {
				participants = append(participants, *partA)
			}
			if partB != nil && (partA == nil || *partB != *partA) {
				participants = append(participants, *partB)
			}
		}

		if err := deleteConversationWithFileLocksTx(ctx, tx, convID, avatarFileID); err != nil {
			return fmt.Errorf("messaging.DeleteConversation: %w", err)
		}
		if err := PublishParticipantInvalidationTx(ctx, tx, convID); err != nil {
			return fmt.Errorf("messaging.DeleteConversation: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	s.invalidateLocalParticipantCache(convID)
	if s.hub != nil && len(participants) > 0 {
		s.hub.SendToUsers(participants, Event{
			Type: EventConversationDeleted,
			Payload: map[string]any{
				"conversation_id": convID,
				"deleted_by":      callerID,
			},
		})
	}

	return nil
}

// deleteConversationWithFileLocksTx follows strict lock hierarchy
// (conversations -> messages(sorted) -> files(sorted)) before executing DELETE FROM conversations,
// preventing FK ON DELETE SET NULL on files.conversation_id from acquiring out-of-order file locks.
func deleteConversationWithFileLocksTx(ctx context.Context, tx *sql.Tx, convID uuid.UUID, knownAvatarID *uuid.UUID) error {
	var dummy int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM conversations WHERE id = $1 FOR UPDATE`, convID).Scan(&dummy); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("lock conversation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT id FROM messages WHERE conversation_id = $1 ORDER BY id ASC FOR UPDATE`, convID); err != nil {
		return fmt.Errorf("lock conversation messages: %w", err)
	}

	candidates := make(map[uuid.UUID]string)
	rows, qErr := tx.QueryContext(ctx, `
		SELECT ma.file_id, COALESCE(f.drive_file_id, '')
		FROM message_attachments ma
		JOIN messages m ON ma.message_id = m.id
		LEFT JOIN files f ON f.id = ma.file_id
		WHERE m.conversation_id = $1
		UNION
		SELECT id, COALESCE(drive_file_id, '')
		FROM files
		WHERE conversation_id = $1
	`, convID)
	if qErr != nil && !strings.Contains(qErr.Error(), "does not exist") {
		return qErr
	}
	if qErr == nil {
		for rows.Next() {
			var fID uuid.UUID
			var dfID string
			if err := rows.Scan(&fID, &dfID); err != nil {
				rows.Close()
				return err
			}
			candidates[fID] = dfID
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
	}

	avatarID := knownAvatarID
	if avatarID == nil {
		var convAvatar *uuid.UUID
		_ = tx.QueryRowContext(ctx, "SELECT avatar_file_id FROM conversations WHERE id = $1", convID).Scan(&convAvatar)
		avatarID = convAvatar
	}
	if avatarID != nil && *avatarID != uuid.Nil {
		var dfID sql.NullString
		_ = tx.QueryRowContext(ctx, "SELECT drive_file_id FROM files WHERE id = $1", *avatarID).Scan(&dfID)
		candidates[*avatarID] = dfID.String
	}

	fileIDs := make([]uuid.UUID, 0, len(candidates))
	for fID := range candidates {
		fileIDs = append(fileIDs, fID)
	}
	if err := files.LockFilesForUpdate(ctx, tx, fileIDs...); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM conversations WHERE id = $1`, convID); err != nil {
		return err
	}

	return queueUnreferencedFilesAfterLockTx(ctx, tx, files.UniqueSortedUUIDs(fileIDs...), candidates)
}

// queueUnreferencedFilesTx acquires file-row FOR UPDATE locks in deterministic ascending UUID order
// and queues storage cleanup only for files with zero remaining active references.
func queueUnreferencedFilesTx(ctx context.Context, tx *sql.Tx, fileIDs []uuid.UUID, driveFileIDs map[uuid.UUID]string) error {
	sortedIDs := files.UniqueSortedUUIDs(fileIDs...)
	if err := files.LockFilesForUpdate(ctx, tx, sortedIDs...); err != nil {
		return err
	}
	return queueUnreferencedFilesAfterLockTx(ctx, tx, sortedIDs, driveFileIDs)
}

func queueUnreferencedFilesAfterLockTx(ctx context.Context, tx *sql.Tx, sortedIDs []uuid.UUID, driveFileIDs map[uuid.UUID]string) error {
	for _, fID := range sortedIDs {
		hasRefs, err := files.HasActiveFileReferences(ctx, tx, fID)
		if err != nil {
			return err
		}
		if !hasRefs {
			dfIDStr := ""
			if driveFileIDs != nil {
				dfIDStr = driveFileIDs[fID]
			}
			if dfIDStr == "" {
				var driveFileID sql.NullString
				_ = tx.QueryRowContext(ctx, "SELECT drive_file_id FROM files WHERE id = $1", fID).Scan(&driveFileID)
				if driveFileID.Valid {
					dfIDStr = driveFileID.String
				}
			}
			if err := files.QueueStorageCleanup(ctx, tx, fID, dfIDStr); err != nil {
				return err
			}
		}
	}
	return nil
}
