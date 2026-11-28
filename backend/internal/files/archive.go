package files

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/gdrive"
)

// ArchiveMetadata represents a chat history export artifact.
type ArchiveMetadata struct {
	Version        string    `json:"version"`
	ExportedAt     time.Time `json:"exported_at"`
	UserID         uuid.UUID `json:"user_id"`
	ConversationID uuid.UUID `json:"conversation_id"`
	MessageCount   int       `json:"message_count"`
	ArchiveFileID  uuid.UUID `json:"archive_file_id"`
	DriveFileID    string    `json:"drive_file_id"`
}

// EncryptedMessageRecord represents an exported E2EE ciphertext message.
type EncryptedMessageRecord struct {
	ID        uuid.UUID  `json:"id"`
	SenderID  uuid.UUID  `json:"sender_id"`
	Envelope  string     `json:"envelope"` // E2EE envelope ciphertext
	CreatedAt time.Time  `json:"created_at"`
	EditedAt  *time.Time `json:"edited_at,omitempty"`
}

// ChatHistoryArchive represents the structured, encrypted export file.
type ChatHistoryArchive struct {
	FormatVersion  string                   `json:"format_version"` // "veza-chat-archive-v1"
	ConversationID uuid.UUID                `json:"conversation_id"`
	ExportedBy     uuid.UUID                `json:"exported_by"`
	ExportedAt     time.Time                `json:"exported_at"`
	MessageCount   int                      `json:"message_count"`
	Messages       []EncryptedMessageRecord `json:"messages"`
}

// ExportConversationArchive exports a conversation's encrypted messages and stores the archive in Google Drive under chat-archives/.
func (s *Service) ExportConversationArchive(ctx context.Context, callerID, convID uuid.UUID) (*ArchiveMetadata, error) {
	if s.db == nil {
		return nil, errors.New("database not configured")
	}

	// 1. Verify caller participation
	var isParticipant bool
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
	`, convID, callerID).Scan(&isParticipant)
	if err != nil {
		return nil, fmt.Errorf("check participant: %w", err)
	}
	if !isParticipant {
		return nil, ErrAccessDenied
	}

	// 2. Fetch message history (encrypted envelopes remain encrypted)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, sender_id, COALESCE(ciphertext, body, ''), created_at, edited_at
		FROM messages
		WHERE conversation_id = $1
		ORDER BY created_at ASC, id ASC
	`, convID)
	if err != nil {
		return nil, fmt.Errorf("fetch messages: %w", err)
	}
	defer rows.Close()

	var messages []EncryptedMessageRecord
	for rows.Next() {
		var m EncryptedMessageRecord
		var editedAt sql.NullTime
		if err := rows.Scan(&m.ID, &m.SenderID, &m.Envelope, &m.CreatedAt, &editedAt); err != nil {
			return nil, fmt.Errorf("scan message: %w", err)
		}
		if editedAt.Valid {
			m.EditedAt = &editedAt.Time
		}
		messages = append(messages, m)
	}

	// 3. Serialize archive
	archive := ChatHistoryArchive{
		FormatVersion:  "veza-chat-archive-v1",
		ConversationID: convID,
		ExportedBy:     callerID,
		ExportedAt:     time.Now().UTC(),
		MessageCount:   len(messages),
		Messages:       messages,
	}

	archiveBytes, err := json.Marshal(archive)
	if err != nil {
		return nil, fmt.Errorf("marshal archive: %w", err)
	}

	// 4. Upload archive to Google Drive under user's chat-archives folder
	archiveFilename := fmt.Sprintf("chat-archive-%s-%d.json", convID.String(), time.Now().Unix())
	record, err := s.UploadWithOptions(ctx, callerID, &convID, archiveFilename, archiveBytes, "application/json", false, gdrive.CategoryChatArchives)
	if err != nil {
		return nil, fmt.Errorf("upload archive: %w", err)
	}

	return &ArchiveMetadata{
		Version:        archive.FormatVersion,
		ExportedAt:     archive.ExportedAt,
		UserID:         callerID,
		ConversationID: convID,
		MessageCount:   len(messages),
		ArchiveFileID:  record.ID,
		DriveFileID:    record.DriveFileID,
	}, nil
}
