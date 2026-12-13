package files

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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
	ID           uuid.UUID  `json:"id"`
	SenderID     uuid.UUID  `json:"sender_id"`
	IsEncrypted  bool       `json:"is_encrypted,omitempty"`
	Envelope     string     `json:"envelope"` // E2EE envelope ciphertext
	EphemeralKey string     `json:"ephemeral_key,omitempty"`
	Nonce        string     `json:"nonce,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	EditedAt     *time.Time `json:"edited_at,omitempty"`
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

	// 2. Stream active, non-deleted, non-expired message history visible to caller directly into a temp file
	// so large histories avoid full-archive heap buffering.
	rows, err := s.db.QueryContext(ctx, `
		SELECT m.id, m.sender_id, m.is_encrypted, COALESCE(m.ciphertext, m.body, ''),
		       COALESCE(m.ephemeral_key, ''), COALESCE(m.nonce, ''), m.created_at, m.edited_at
		FROM messages m
		WHERE m.conversation_id = $1
		  AND m.deleted_for_all = FALSE
		  AND (m.expires_at IS NULL OR m.expires_at > now())
		  AND NOT EXISTS (
			  SELECT 1 FROM deleted_messages_for_user d
			  WHERE d.message_id = m.id AND d.user_id = $2
		  )
		ORDER BY m.created_at ASC, m.id ASC
	`, convID, callerID)
	if err != nil {
		return nil, fmt.Errorf("fetch messages: %w", err)
	}
	defer rows.Close()

	tmpFile, err := os.CreateTemp("", "veza-archive-*.json")
	if err != nil {
		return nil, fmt.Errorf("create temp archive: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}()

	bw := bufio.NewWriterSize(tmpFile, 32*1024)
	var totalBytes int64
	exportedAt := time.Now().UTC()
	const formatVersion = "veza-chat-archive-v1"
	headerJSON, err := json.Marshal(struct {
		FormatVersion  string    `json:"format_version"`
		ConversationID uuid.UUID `json:"conversation_id"`
		ExportedBy     uuid.UUID `json:"exported_by"`
		ExportedAt     time.Time `json:"exported_at"`
	}{
		FormatVersion:  formatVersion,
		ConversationID: convID,
		ExportedBy:     callerID,
		ExportedAt:     exportedAt,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal archive header: %w", err)
	}
	// Open object reusing marshaled header fields cleanly and start messages array.
	n, err := bw.Write(headerJSON[:len(headerJSON)-1])
	if err != nil {
		return nil, fmt.Errorf("write archive header: %w", err)
	}
	totalBytes += int64(n)
	n, err = bw.WriteString(`,"messages":[`)
	if err != nil {
		return nil, fmt.Errorf("write archive messages prefix: %w", err)
	}
	totalBytes += int64(n)
	if s.maxFileSize > 0 && totalBytes > s.maxFileSize {
		return nil, ErrFileTooLarge
	}

	msgCount := 0
	for rows.Next() {
		var m EncryptedMessageRecord
		var editedAt sql.NullTime
		if err := rows.Scan(&m.ID, &m.SenderID, &m.IsEncrypted, &m.Envelope, &m.EphemeralKey, &m.Nonce, &m.CreatedAt, &editedAt); err != nil {
			return nil, fmt.Errorf("scan message: %w", err)
		}
		if editedAt.Valid {
			m.EditedAt = &editedAt.Time
		}
		recBytes, err := json.Marshal(m)
		if err != nil {
			return nil, fmt.Errorf("marshal archive message: %w", err)
		}
		sepLen := int64(0)
		if msgCount > 0 {
			sepLen = 1
		}
		if s.maxFileSize > 0 && totalBytes+sepLen+int64(len(recBytes)) > s.maxFileSize {
			return nil, ErrFileTooLarge
		}
		if msgCount > 0 {
			if err := bw.WriteByte(','); err != nil {
				return nil, fmt.Errorf("write archive separator: %w", err)
			}
			totalBytes++
		}
		n, err = bw.Write(recBytes)
		if err != nil {
			return nil, fmt.Errorf("write archive message: %w", err)
		}
		totalBytes += int64(n)
		msgCount++
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate messages: %w", err)
	}

	n, err = fmt.Fprintf(bw, `],"message_count":%d}`, msgCount)
	if err != nil {
		return nil, fmt.Errorf("write archive footer: %w", err)
	}
	totalBytes += int64(n)
	if s.maxFileSize > 0 && totalBytes > s.maxFileSize {
		return nil, ErrFileTooLarge
	}
	if err := bw.Flush(); err != nil {
		return nil, fmt.Errorf("flush archive: %w", err)
	}
	info, err := tmpFile.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat temp archive: %w", err)
	}
	if s.maxFileSize > 0 && info.Size() > s.maxFileSize {
		return nil, ErrFileTooLarge
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek temp archive: %w", err)
	}

	// 4. Upload archive to Google Drive under user's private chat-archives folder.
	// Stored with conversation_id = nil because an export belongs strictly to the exporting user,
	// never to other participants of the conversation.
	archiveFilename := fmt.Sprintf("chat-archive-%s-%d.json", convID.String(), time.Now().Unix())
	record, err := s.UploadStream(ctx, callerID, nil, archiveFilename, tmpFile, info.Size(), "application/json", false, gdrive.CategoryChatArchives)
	if err != nil {
		return nil, fmt.Errorf("upload archive: %w", err)
	}

	return &ArchiveMetadata{
		Version:        formatVersion,
		ExportedAt:     exportedAt,
		UserID:         callerID,
		ConversationID: convID,
		MessageCount:   msgCount,
		ArchiveFileID:  record.ID,
		DriveFileID:    record.DriveFileID,
	}, nil
}
