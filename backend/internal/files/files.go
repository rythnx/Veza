// Package files manages file uploads, downloads, and metadata persistence.
// Files are stored in Google Drive via gdrive.StorageProvider, with
// metadata stored in PostgreSQL. The frontend never accesses Google Drive directly.
package files

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/gdrive"
)

var (
	ErrFileNotFound                = errors.New("file not found")
	ErrAccessDenied                = errors.New("access denied to file")
	ErrFileTooLarge                = errors.New("file exceeds maximum allowed size")
	ErrInvalidFileType             = errors.New("unsupported or disallowed file type")
	ErrStorageDisabled             = errors.New("cloud file storage is not configured")
	ErrNotAnImage                  = errors.New("avatar must be a valid image format (JPEG, PNG, WebP, GIF)")
	ErrViewOnceExpired             = errors.New("view-once media has already been viewed and expired")
	ErrViewOnceClaimRequired       = fmt.Errorf("%w: view-once media must be claimed via consume before downloading", ErrAccessDenied)
	ErrSenderCannotConsumeViewOnce = errors.New("sender cannot consume their own view-once attachment")
	ErrFileStillReferenced         = errors.New("file is actively referenced by messages or conversations")
)

const viewOnceGrantTTL = 60 * time.Second

func generateViewOnceGrant() (string, string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	raw := base64.RawURLEncoding.EncodeToString(buf)
	return raw, hashViewOnceGrant(raw), nil
}

func hashViewOnceGrant(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ValidateAvatarImage strictly inspects binary content for genuine image signatures
// (JPEG, PNG, WebP, GIF), strictly rejecting PDFs, ZIPs, HTML, text, and polyglots.
func ValidateAvatarImage(content []byte) (string, error) {
	if len(content) < 12 {
		return "", ErrNotAnImage
	}

	// 1. Reject forbidden file headers (PDF, ZIP, HTML/XML/SVG, scripts)
	if bytes.HasPrefix(content, []byte("%PDF-")) ||
		bytes.HasPrefix(content, []byte("PK\x03\x04")) ||
		bytes.HasPrefix(content, []byte("7z\xBC\xAF\x27\x1C")) ||
		bytes.HasPrefix(content, []byte("\x1F\x8B")) ||
		bytes.HasPrefix(content, []byte("<!DOCTYPE")) ||
		bytes.HasPrefix(content, []byte("<html")) ||
		bytes.HasPrefix(content, []byte("<?xml")) ||
		bytes.HasPrefix(content, []byte("<svg")) {
		return "", ErrNotAnImage
	}

	// 2. Validate JPEG: starts with FF D8 FF
	if len(content) >= 3 && content[0] == 0xFF && content[1] == 0xD8 && content[2] == 0xFF {
		return "image/jpeg", nil
	}

	// 3. Validate PNG: 8-byte signature: 89 50 4E 47 0D 0A 1A 0A
	if len(content) >= 8 &&
		content[0] == 0x89 && content[1] == 0x50 && content[2] == 0x4E && content[3] == 0x47 &&
		content[4] == 0x0D && content[5] == 0x0A && content[6] == 0x1A && content[7] == 0x0A {
		return "image/png", nil
	}

	// 4. Validate GIF: GIF87a or GIF89a
	if len(content) >= 6 && (string(content[:6]) == "GIF87a" || string(content[:6]) == "GIF89a") {
		return "image/gif", nil
	}

	// 5. Validate WebP: starts with "RIFF" and bytes 8..12 are "WEBP"
	if len(content) >= 12 && string(content[0:4]) == "RIFF" && string(content[8:12]) == "WEBP" {
		return "image/webp", nil
	}

	return "", ErrNotAnImage
}

// Allowed MIME types for VEZA uploads
var allowedMIMETypes = map[string]bool{
	// Images
	"image/jpeg": true,
	"image/png":  true,
	"image/webp": true,
	"image/gif":  true,
	"image/avif": true,
	// Video
	"video/mp4":  true,
	"video/webm": true,
	// Audio (Voice Messages)
	"audio/webm":  true,
	"audio/ogg":   true,
	"audio/mp4":   true,
	"audio/mpeg":  true,
	"audio/wav":   true,
	"audio/aac":   true,
	"audio/x-m4a": true,
	// Documents & Archives
	"application/pdf":          true,
	"application/zip":          true,
	"text/plain":               true,
	"application/json":         true, // System archives & user data exports
	"application/octet-stream": true, // Encrypted ciphertext blobs & binary
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document": true, // docx
}

// FileRecord represents a stored file's metadata from PostgreSQL.
type FileRecord struct {
	ID               uuid.UUID              `json:"id"`
	OwnerID          uuid.UUID              `json:"owner_id"`
	ConversationID   *uuid.UUID             `json:"conversation_id,omitempty"`
	OriginalName     string                 `json:"original_name"`
	MimeType         string                 `json:"mime_type"`
	SizeBytes        int64                  `json:"size_bytes"`
	IsViewOnce       bool                   `json:"is_view_once"`
	ConsumedAt       *time.Time             `json:"consumed_at,omitempty"`
	ConsumedBy       *uuid.UUID             `json:"consumed_by,omitempty"`
	Provider         string                 `json:"-"`
	DriveFileID      string                 `json:"-"` // Google Drive object ID
	DriveFolderID    string                 `json:"-"` // Google Drive parent folder ID
	InternalFilename string                 `json:"-"` // Safe internal name
	Checksum         string                 `json:"-"` // SHA-256
	StorageCategory  gdrive.StorageCategory `json:"-"`
	GitHubPath       string                 `json:"-"` // legacy fallback
	Status           string                 `json:"status,omitempty"`
	CreatedAt        time.Time              `json:"created_at"`
}

// Service coordinates file storage between PostgreSQL and Google Drive.
type Service struct {
	db          *db.DB
	provider    gdrive.StorageProvider
	folderMgr   *gdrive.FolderManager
	maxFileSize int64
}

// NewService creates a file management service using Google Drive.
func NewService(database *db.DB, provider gdrive.StorageProvider, folderMgr *gdrive.FolderManager, maxFileSize int64) *Service {
	return &Service{
		db:          database,
		provider:    provider,
		folderMgr:   folderMgr,
		maxFileSize: maxFileSize,
	}
}

// DB returns the underlying database handle.
func (s *Service) DB() *db.DB {
	return s.db
}

// Provider returns the storage provider.
func (s *Service) Provider() gdrive.StorageProvider {
	return s.provider
}

// Upload stores an attachment file in Google Drive and records its metadata in PostgreSQL.
func (s *Service) Upload(ctx context.Context, ownerID uuid.UUID, convID *uuid.UUID, originalName string, content []byte) (*FileRecord, error) {
	return s.UploadWithOptions(ctx, ownerID, convID, originalName, content, "", false, gdrive.CategoryAttachments)
}

// UploadWithMime stores a file with explicit MIME type (e.g. for avatar images).
func (s *Service) UploadWithMime(ctx context.Context, ownerID uuid.UUID, convID *uuid.UUID, originalName string, content []byte, mimeType string) (*FileRecord, error) {
	category := gdrive.CategoryAttachments
	if convID == nil {
		category = gdrive.CategoryProfile
	}
	return s.UploadWithOptions(ctx, ownerID, convID, originalName, content, mimeType, false, category)
}

// detectAndValidateMime checks the content against known signatures and returns a sanitized MIME type.
func detectAndValidateMime(originalName string, content []byte, claimedMime string) (string, error) {
	// Strip optional UTF-8 BOM before sniffing so text/HTML/XML/SVG checks cannot be bypassed.
	withoutBOM := bytes.TrimPrefix(content, []byte{0xEF, 0xBB, 0xBF})
	trimmed := bytes.TrimSpace(withoutBOM)
	lowerTrimmed := bytes.ToLower(trimmed)

	// Block HTML, XML, SVG, and script injection regardless of claimed MIME or extension
	if bytes.HasPrefix(lowerTrimmed, []byte("<!doctype")) ||
		bytes.HasPrefix(lowerTrimmed, []byte("<html")) ||
		bytes.HasPrefix(lowerTrimmed, []byte("<script")) ||
		bytes.HasPrefix(lowerTrimmed, []byte("<svg")) ||
		bytes.HasPrefix(lowerTrimmed, []byte("<?xml")) {
		return "", fmt.Errorf("%w: active HTML/XML/SVG content is not permitted", ErrInvalidFileType)
	}

	sniffed := http.DetectContentType(withoutBOM)
	cleanSniffed := strings.ToLower(strings.TrimSpace(strings.Split(sniffed, ";")[0]))

	if cleanSniffed == "text/html" || cleanSniffed == "text/xml" || cleanSniffed == "application/xml" {
		return "", fmt.Errorf("%w: html or xml content detected", ErrInvalidFileType)
	}

	claimed := strings.ToLower(strings.TrimSpace(strings.Split(claimedMime, ";")[0]))

	if claimed != "" {
		if !allowedMIMETypes[claimed] {
			return "", fmt.Errorf("%w: %s", ErrInvalidFileType, claimed)
		}

		switch claimed {
		case "image/jpeg":
			if len(content) < 3 || content[0] != 0xFF || content[1] != 0xD8 || content[2] != 0xFF {
				return "", fmt.Errorf("%w: payload does not match JPEG signature", ErrInvalidFileType)
			}
		case "image/png":
			if len(content) < 8 || !bytes.Equal(content[:8], []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}) {
				return "", fmt.Errorf("%w: payload does not match PNG signature", ErrInvalidFileType)
			}
		case "image/gif":
			if len(content) < 6 || (string(content[:6]) != "GIF87a" && string(content[:6]) != "GIF89a") {
				return "", fmt.Errorf("%w: payload does not match GIF signature", ErrInvalidFileType)
			}
		case "image/webp":
			if len(content) < 12 || string(content[0:4]) != "RIFF" || string(content[8:12]) != "WEBP" {
				return "", fmt.Errorf("%w: payload does not match WebP signature", ErrInvalidFileType)
			}
		case "image/avif":
			if len(content) < 12 || string(content[4:8]) != "ftyp" || (!bytes.Contains(content[8:min(len(content), 32)], []byte("avif")) && !bytes.Contains(content[8:min(len(content), 32)], []byte("avis"))) {
				return "", fmt.Errorf("%w: payload does not match AVIF signature", ErrInvalidFileType)
			}
		case "video/mp4", "audio/mp4", "audio/x-m4a":
			if len(content) < 12 || string(content[4:8]) != "ftyp" {
				return "", fmt.Errorf("%w: payload does not match MP4/ISO-BMFF signature", ErrInvalidFileType)
			}
		case "video/webm", "audio/webm":
			if len(content) < 4 || !bytes.Equal(content[:4], []byte{0x1A, 0x45, 0xDF, 0xA3}) {
				return "", fmt.Errorf("%w: payload does not match WebM signature", ErrInvalidFileType)
			}
		case "audio/ogg":
			if !bytes.HasPrefix(content, []byte("OggS")) {
				return "", fmt.Errorf("%w: payload does not match OGG signature", ErrInvalidFileType)
			}
		case "audio/wav":
			if len(content) < 12 || string(content[0:4]) != "RIFF" || string(content[8:12]) != "WAVE" {
				return "", fmt.Errorf("%w: payload does not match WAV signature", ErrInvalidFileType)
			}
		case "audio/mpeg":
			hasID3 := len(content) >= 3 && string(content[:3]) == "ID3"
			hasFrame := len(content) >= 2 && content[0] == 0xFF && (content[1]&0xE0) == 0xE0
			if !hasID3 && !hasFrame {
				return "", fmt.Errorf("%w: payload does not match MPEG audio signature", ErrInvalidFileType)
			}
		case "application/pdf":
			if !bytes.HasPrefix(content, []byte("%PDF-")) {
				return "", fmt.Errorf("%w: payload does not match PDF signature", ErrInvalidFileType)
			}
		case "application/zip", "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
			if !bytes.HasPrefix(content, []byte("PK\x03\x04")) {
				return "", fmt.Errorf("%w: payload does not match ZIP signature", ErrInvalidFileType)
			}
		case "application/json":
			if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
				return "", fmt.Errorf("%w: payload does not match JSON signature", ErrInvalidFileType)
			}
		}
		return claimed, nil
	}

	finalMime := cleanSniffed
	if finalMime == "application/octet-stream" {
		ext := filepath.Ext(originalName)
		if extMime := mime.TypeByExtension(ext); extMime != "" {
			extClean := strings.ToLower(strings.TrimSpace(strings.Split(extMime, ";")[0]))
			switch extClean {
			case "image/png":
				if len(content) >= 8 && bytes.Equal(content[:8], []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}) {
					finalMime = extClean
				}
			case "image/jpeg":
				if len(content) >= 3 && content[0] == 0xFF && content[1] == 0xD8 && content[2] == 0xFF {
					finalMime = extClean
				}
			case "image/gif":
				if len(content) >= 6 && (string(content[:6]) == "GIF87a" || string(content[:6]) == "GIF89a") {
					finalMime = extClean
				}
			case "image/webp":
				if len(content) >= 12 && string(content[0:4]) == "RIFF" && string(content[8:12]) == "WEBP" {
					finalMime = extClean
				}
			case "application/pdf":
				if bytes.HasPrefix(content, []byte("%PDF-")) {
					finalMime = extClean
				}
			case "application/zip":
				if bytes.HasPrefix(content, []byte("PK\x03\x04")) {
					finalMime = extClean
				}
			default:
				if allowedMIMETypes[extClean] {
					finalMime = extClean
				}
			}
		}
	}

	if !allowedMIMETypes[finalMime] {
		return "", fmt.Errorf("%w: %s", ErrInvalidFileType, finalMime)
	}
	return finalMime, nil
}

// UploadStream streams file content directly to Google Drive with O(1) bounded memory (~64KB buffer),
// inspecting headers using a bounded initial buffer without buffering the whole file in RAM.
func (s *Service) UploadStream(ctx context.Context, ownerID uuid.UUID, convID *uuid.UUID, originalName string, content io.Reader, size int64, mimeType string, isViewOnce bool, categories ...gdrive.StorageCategory) (*FileRecord, error) {
	if s.provider == nil || !s.provider.IsConfigured() {
		return nil, ErrStorageDisabled
	}

	if size < 0 {
		return nil, errors.New("files.Upload: invalid negative file size")
	}
	if s.maxFileSize > 0 && size > s.maxFileSize {
		return nil, ErrFileTooLarge
	}

	// Verify conversation participation if an associated conversation is specified
	if convID != nil && s.db != nil {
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
		`, *convID, ownerID).Scan(&isParticipant)
		if err != nil {
			return nil, fmt.Errorf("files.Upload: check participant: %w", err)
		}
		if !isParticipant {
			return nil, ErrAccessDenied
		}
	}

	// Sniff magic bytes from up to 4KB header without holding whole payload in RAM
	head := make([]byte, 4096)
	n, readErr := io.ReadFull(content, head)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("files.Upload: read header: %w", readErr)
	}
	head = head[:n]

	cleanMime, err := detectAndValidateMime(originalName, head, mimeType)
	if err != nil {
		return nil, err
	}

	fileID := uuid.New()
	cleanName := filepath.Base(originalName)
	if cleanName == "" || cleanName == "." {
		cleanName = "attachment"
	}

	category := gdrive.CategoryAttachments
	if convID == nil {
		category = gdrive.CategoryProfile
	}
	if len(categories) > 0 && categories[0] != "" {
		category = categories[0]
	}

	// Resolve the target user's Google Drive category folder
	var folderID string
	if s.folderMgr != nil {
		resolvedID, err := s.folderMgr.ResolveFolderForCategory(ctx, ownerID, category)
		if err != nil {
			return nil, fmt.Errorf("files: resolve drive folder: %w", err)
		}
		folderID = resolvedID
	}

	internalFilename := fmt.Sprintf("%s.enc", fileID.String())

	// Combine sniffed header with remainder of stream, bounded by configured maxFileSize
	var combinedReader io.Reader = io.MultiReader(bytes.NewReader(head), content)
	if s.maxFileSize > 0 {
		combinedReader = io.LimitReader(combinedReader, s.maxFileSize+1)
	}

	// Stream upload to Google Drive under the user's isolated folder with O(1) memory
	driveMeta, err := s.provider.Upload(ctx, folderID, internalFilename, cleanMime, combinedReader, size)
	if err != nil {
		return nil, fmt.Errorf("files: gdrive upload failed: %w", err)
	}

	finalSize := size
	if driveMeta.SizeBytes > 0 {
		finalSize = driveMeta.SizeBytes
	}
	if s.maxFileSize > 0 && finalSize > s.maxFileSize {
		go func(fID string) {
			_ = s.provider.Delete(context.Background(), fID)
		}(driveMeta.ID)
		return nil, ErrFileTooLarge
	}

	// Record metadata in PostgreSQL
	record := &FileRecord{
		ID:               fileID,
		OwnerID:          ownerID,
		ConversationID:   convID,
		OriginalName:     cleanName,
		MimeType:         cleanMime,
		SizeBytes:        finalSize,
		IsViewOnce:       isViewOnce,
		Provider:         "gdrive",
		DriveFileID:      driveMeta.ID,
		DriveFolderID:    folderID,
		InternalFilename: internalFilename,
		Checksum:         driveMeta.Checksum,
		StorageCategory:  category,
		CreatedAt:        time.Now(),
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO files (
			id, owner_id, conversation_id, original_name, mime_type, size_bytes,
			is_view_once, provider, drive_file_id, drive_folder_id, internal_filename,
			checksum, storage_category, migration_status, created_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'completed', $14)
	`, record.ID, record.OwnerID, record.ConversationID, record.OriginalName, record.MimeType, record.SizeBytes,
		record.IsViewOnce, record.Provider, record.DriveFileID, record.DriveFolderID, record.InternalFilename,
		record.Checksum, string(record.StorageCategory), record.CreatedAt)
	if err != nil {
		// Asynchronously cleanup orphaned storage blob in Google Drive (compensating cleanup)
		go func(fID string) {
			if cleanErr := s.provider.Delete(context.Background(), fID); cleanErr != nil {
				log.Printf("files: orphaned drive storage cleanup failed for %s: %v", fID, cleanErr)
			}
		}(driveMeta.ID)
		return nil, fmt.Errorf("files: db insert failed: %w", err)
	}

	return record, nil
}

// UploadWithOptions stores a file with explicit MIME type, View Once configuration, and optional storage category.
func (s *Service) UploadWithOptions(ctx context.Context, ownerID uuid.UUID, convID *uuid.UUID, originalName string, content []byte, mimeType string, isViewOnce bool, categories ...gdrive.StorageCategory) (*FileRecord, error) {
	return s.UploadStream(ctx, ownerID, convID, originalName, bytes.NewReader(content), int64(len(content)), mimeType, isViewOnce, categories...)
}

// GetRecord returns file metadata after verifying access permissions and View Once consumption.
func (s *Service) GetRecord(ctx context.Context, callerID, fileID uuid.UUID) (*FileRecord, error) {
	var rec FileRecord
	var (
		providerNull         sql.NullString
		driveFileIDNull      sql.NullString
		driveFolderIDNull    sql.NullString
		internalFilenameNull sql.NullString
		checksumNull         sql.NullString
		storageCategoryNull  sql.NullString
		githubPathNull       sql.NullString
		statusNull           sql.NullString
	)

	err := s.db.QueryRowContext(ctx, `
		SELECT id, owner_id, conversation_id, original_name, mime_type, size_bytes,
		       COALESCE(is_view_once, FALSE), consumed_at, consumed_by,
		       provider, drive_file_id, drive_folder_id, internal_filename,
		       checksum, storage_category, github_path, created_at,
		       COALESCE(status, 'active')
		FROM files WHERE id = $1
	`, fileID).Scan(
		&rec.ID, &rec.OwnerID, &rec.ConversationID,
		&rec.OriginalName, &rec.MimeType, &rec.SizeBytes,
		&rec.IsViewOnce, &rec.ConsumedAt, &rec.ConsumedBy,
		&providerNull, &driveFileIDNull, &driveFolderIDNull, &internalFilenameNull,
		&checksumNull, &storageCategoryNull, &githubPathNull, &rec.CreatedAt,
		&statusNull,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFileNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("files: getRecord query: %w", err)
	}
	fileStatus := strings.TrimSpace(statusNull.String)
	if !statusNull.Valid || fileStatus != "active" {
		return nil, ErrFileNotFound
	}
	rec.Status = fileStatus

	rec.Provider = providerNull.String
	rec.DriveFileID = driveFileIDNull.String
	rec.DriveFolderID = driveFolderIDNull.String
	rec.InternalFilename = internalFilenameNull.String
	rec.Checksum = checksumNull.String
	rec.StorageCategory = gdrive.StorageCategory(storageCategoryNull.String)
	rec.GitHubPath = githubPathNull.String

	// Chat history export archives are strictly private to the exporting owner,
	// even if associated metadata exists or other participants remain in the conversation.
	if rec.StorageCategory == gdrive.CategoryChatArchives {
		if callerID == uuid.Nil || rec.OwnerID != callerID {
			return nil, ErrAccessDenied
		}
		return &rec, nil
	}

	// Access authorization:
	// Once linked to message_attachments, visibility strictly follows non-deleted, non-expired messages
	// visible to callerID in an active conversation (never falling back to rec.ConversationID).
	var hasAnyAttachment bool
	if err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM message_attachments WHERE file_id = $1)
	`, rec.ID).Scan(&hasAnyAttachment); err != nil {
		return nil, fmt.Errorf("files: check message attachments: %w", err)
	}

	if hasAnyAttachment {
		hasVisibleAttachment := false
		if callerID != uuid.Nil {
			if err := s.db.QueryRowContext(ctx, `
				SELECT EXISTS(
					SELECT 1 FROM message_attachments ma
					JOIN messages m ON m.id = ma.message_id
					JOIN conversations c ON c.id = m.conversation_id
					WHERE ma.file_id = $1
					  AND m.deleted_for_all = FALSE
					  AND (m.expires_at IS NULL OR m.expires_at > now())
					  AND NOT EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = m.id AND d.user_id = $2)
					  AND (
						(c.is_group = FALSE AND (c.participant_a = $2 OR c.participant_b = $2))
						OR (c.is_group = TRUE AND EXISTS (
							SELECT 1 FROM conversation_participants cp WHERE cp.conversation_id = c.id AND cp.user_id = $2
						))
					  )
				)
			`, rec.ID, callerID).Scan(&hasVisibleAttachment); err != nil {
				return nil, fmt.Errorf("files: check visible attachment: %w", err)
			}
		}
		if !hasVisibleAttachment {
			return nil, ErrAccessDenied
		}
		// View Once media check after authorization so outsiders cannot probe view-once state.
		if rec.IsViewOnce {
			if rec.ConsumedAt != nil {
				return nil, ErrViewOnceExpired
			}
			return nil, ErrViewOnceClaimRequired
		}
		return &rec, nil
	}

	if rec.OwnerID != callerID {
		if rec.ConversationID != nil {
			if callerID == uuid.Nil {
				return nil, ErrAccessDenied
			}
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
			`, *rec.ConversationID, callerID).Scan(&isParticipant)
			if err != nil {
				return nil, fmt.Errorf("files: check conversation access: %w", err)
			}
			if !isParticipant {
				return nil, ErrAccessDenied
			}
		} else {
			// Standalone file (conversation_id IS NULL):
			// STRICT DEFAULT-DENY unless it is the owner's active user avatar (subject to privacy/blocks)
			// OR an active group avatar (public group for any caller, private group for members).
			var isAuthorizedUserAvatar bool
			err := s.db.QueryRowContext(ctx, `
				SELECT EXISTS(
					SELECT 1 FROM users u
					LEFT JOIN user_settings s ON s.user_id = u.id
					WHERE u.id = $2 AND u.avatar_file_id = $1
					  AND COALESCE(u.account_status, 'active') = 'active'
					  AND (
						($3 != '00000000-0000-0000-0000-000000000000'::uuid AND (
							NOT EXISTS (
								SELECT 1 FROM blocked_users b
								WHERE (b.blocker_id = $3 AND b.blocked_id = u.id)
								   OR (b.blocker_id = u.id AND b.blocked_id = $3)
							)
							AND (
								COALESCE(s.profile_photo_visibility, 'everyone') = 'everyone'
								OR (
									COALESCE(s.profile_photo_visibility, 'everyone') = 'contacts'
									AND EXISTS (
										SELECT 1 FROM conversations c
										WHERE ((c.participant_a = $3 AND c.participant_b = u.id) OR (c.participant_a = u.id AND c.participant_b = $3))
										   OR (c.is_group = TRUE
											   AND EXISTS (SELECT 1 FROM conversation_participants cp1 WHERE cp1.conversation_id = c.id AND cp1.user_id = $3)
											   AND EXISTS (SELECT 1 FROM conversation_participants cp2 WHERE cp2.conversation_id = c.id AND cp2.user_id = u.id)
										   )
									)
								)
							)
						))
						OR ($3 = '00000000-0000-0000-0000-000000000000'::uuid AND COALESCE(s.profile_photo_visibility, 'everyone') = 'everyone')
					  )
				)
			`, fileID, rec.OwnerID, callerID).Scan(&isAuthorizedUserAvatar)
			if err != nil {
				return nil, fmt.Errorf("files: check user avatar access: %w", err)
			}
			if !isAuthorizedUserAvatar {
				var isAuthorizedGroupAvatar bool
				err := s.db.QueryRowContext(ctx, `
					SELECT EXISTS(
						SELECT 1 FROM conversations c
						WHERE c.avatar_file_id = $1
						  AND c.is_group = TRUE
						  AND (
							c.is_public = TRUE
							OR ($2 != '00000000-0000-0000-0000-000000000000'::uuid AND EXISTS (
								SELECT 1 FROM conversation_participants cp
								WHERE cp.conversation_id = c.id AND cp.user_id = $2
							))
						  )
					)
				`, fileID, callerID).Scan(&isAuthorizedGroupAvatar)
				if err != nil {
					return nil, fmt.Errorf("files: check group avatar access: %w", err)
				}
				if !isAuthorizedGroupAvatar {
					return nil, ErrAccessDenied
				}
			}
		}
	}

	if rec.IsViewOnce {
		if rec.ConsumedAt != nil {
			return nil, ErrViewOnceExpired
		}
		return nil, ErrViewOnceClaimRequired
	}

	return &rec, nil
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func checkViewOnceRecipientAccessTx(ctx context.Context, q queryRower, callerID, fileID uuid.UUID, convID *uuid.UUID) error {
	var hasAnyAttachment bool
	if err := q.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM message_attachments WHERE file_id = $1)
	`, fileID).Scan(&hasAnyAttachment); err != nil {
		return fmt.Errorf("files: check message attachments: %w", err)
	}
	if hasAnyAttachment {
		var hasVisibleAttachment bool
		if callerID != uuid.Nil {
			if err := q.QueryRowContext(ctx, `
				SELECT EXISTS(
					SELECT 1 FROM message_attachments ma
					JOIN messages m ON m.id = ma.message_id
					JOIN conversations c ON c.id = m.conversation_id
					WHERE ma.file_id = $1
					  AND m.deleted_for_all = FALSE
					  AND (m.expires_at IS NULL OR m.expires_at > now())
					  AND NOT EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = m.id AND d.user_id = $2)
					  AND (
						(c.is_group = FALSE AND (c.participant_a = $2 OR c.participant_b = $2))
						OR (c.is_group = TRUE AND EXISTS (
							SELECT 1 FROM conversation_participants cp WHERE cp.conversation_id = c.id AND cp.user_id = $2
						))
					  )
				)
			`, fileID, callerID).Scan(&hasVisibleAttachment); err != nil {
				return fmt.Errorf("files: check visible attachment: %w", err)
			}
		}
		if !hasVisibleAttachment {
			return ErrAccessDenied
		}
		return nil
	}
	if convID != nil {
		if callerID == uuid.Nil {
			return ErrAccessDenied
		}
		var isParticipant bool
		err := q.QueryRowContext(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM conversations
				WHERE id = $1 AND (
					(is_group = FALSE AND (participant_a = $2 OR participant_b = $2))
					OR (is_group = TRUE AND EXISTS (
						SELECT 1 FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2
					))
				)
			)
		`, *convID, callerID).Scan(&isParticipant)
		if err != nil {
			return fmt.Errorf("files: check conversation access: %w", err)
		}
		if !isParticipant {
			return ErrAccessDenied
		}
		return nil
	}
	return ErrAccessDenied
}

// ClaimViewOnceWithGrant atomically consumes a View Once media attachment and issues
// a short-lived, single-use caller-bound download grant. Exactly one recipient claim succeeds.
func (s *Service) ClaimViewOnceWithGrant(ctx context.Context, callerID, fileID uuid.UUID) (*FileRecord, string, error) {
	if s.db == nil {
		return nil, "", errors.New("database not configured")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", fmt.Errorf("files.ClaimViewOnce: begin tx: %w", err)
	}
	defer tx.Rollback()

	var (
		rec                  FileRecord
		convID               *uuid.UUID
		providerNull         sql.NullString
		driveFileIDNull      sql.NullString
		driveFolderIDNull    sql.NullString
		internalFilenameNull sql.NullString
		checksumNull         sql.NullString
		storageCategoryNull  sql.NullString
		githubPathNull       sql.NullString
		statusNull           sql.NullString
	)

	err = tx.QueryRowContext(ctx, `
		SELECT id, owner_id, conversation_id, original_name, mime_type, size_bytes,
		       COALESCE(is_view_once, FALSE), consumed_at, consumed_by,
		       provider, drive_file_id, drive_folder_id, internal_filename,
		       checksum, storage_category, github_path, created_at,
		       COALESCE(status, 'active')
		FROM files WHERE id = $1
		FOR UPDATE
	`, fileID).Scan(
		&rec.ID, &rec.OwnerID, &convID,
		&rec.OriginalName, &rec.MimeType, &rec.SizeBytes,
		&rec.IsViewOnce, &rec.ConsumedAt, &rec.ConsumedBy,
		&providerNull, &driveFileIDNull, &driveFolderIDNull, &internalFilenameNull,
		&checksumNull, &storageCategoryNull, &githubPathNull, &rec.CreatedAt,
		&statusNull,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrFileNotFound
	}
	if err != nil {
		return nil, "", fmt.Errorf("files.ClaimViewOnce: lock query: %w", err)
	}
	fileStatus := strings.TrimSpace(statusNull.String)
	if !statusNull.Valid || fileStatus != "active" {
		return nil, "", ErrFileNotFound
	}
	rec.Status = fileStatus

	rec.ConversationID = convID
	rec.Provider = providerNull.String
	rec.DriveFileID = driveFileIDNull.String
	rec.DriveFolderID = driveFolderIDNull.String
	rec.InternalFilename = internalFilenameNull.String
	rec.Checksum = checksumNull.String
	rec.StorageCategory = gdrive.StorageCategory(storageCategoryNull.String)
	rec.GitHubPath = githubPathNull.String

	if !rec.IsViewOnce {
		return nil, "", errors.New("file is not view-once")
	}

	// If already consumed, entitlement has expired
	if rec.ConsumedAt != nil {
		return nil, "", ErrViewOnceExpired
	}

	// Sender is strictly forbidden from consuming the recipient's one-time entitlement
	if rec.OwnerID == callerID {
		return nil, "", ErrAccessDenied
	}

	if err := checkViewOnceRecipientAccessTx(ctx, tx, callerID, fileID, rec.ConversationID); err != nil {
		return nil, "", err
	}

	grantToken, grantHash, err := generateViewOnceGrant()
	if err != nil {
		return nil, "", fmt.Errorf("files.ClaimViewOnce: generate grant: %w", err)
	}
	grantExpiry := time.Now().Add(viewOnceGrantTTL)

	// Atomic state transition
	res, err := tx.ExecContext(ctx, `
		UPDATE files
		SET consumed_at = now(),
		    consumed_by = $1,
		    view_once_grant_hash = $2,
		    view_once_grant_expires_at = $3,
		    view_once_grant_used_at = NULL
		WHERE id = $4 AND is_view_once = TRUE AND consumed_at IS NULL
	`, callerID, grantHash, grantExpiry, fileID)
	if err != nil {
		return nil, "", fmt.Errorf("files.ClaimViewOnce: update: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return nil, "", err
	}
	if rows == 0 {
		return nil, "", ErrViewOnceExpired
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE messages
		SET view_once_consumed_at = COALESCE(view_once_consumed_at, now())
		WHERE id IN (SELECT message_id FROM message_attachments WHERE file_id = $1)
	`, fileID); err != nil {
		return nil, "", fmt.Errorf("files.ClaimViewOnce: sync message consumed_at: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, "", fmt.Errorf("files.ClaimViewOnce: commit: %w", err)
	}

	now := time.Now()
	rec.ConsumedAt = &now
	rec.ConsumedBy = &callerID
	return &rec, grantToken, nil
}

// ClaimViewOnce atomically claims a View Once media attachment.
func (s *Service) ClaimViewOnce(ctx context.Context, callerID, fileID uuid.UUID) (*FileRecord, error) {
	rec, _, err := s.ClaimViewOnceWithGrant(ctx, callerID, fileID)
	return rec, err
}

// ConsumeViewOnce atomically consumes a View Once media attachment.
func (s *Service) ConsumeViewOnce(ctx context.Context, callerID, fileID uuid.UUID) (*FileRecord, error) {
	return s.ClaimViewOnce(ctx, callerID, fileID)
}

// RedeemViewOnceGrant atomically validates and burns a caller-bound single-use view-once grant.
// It holds FOR UPDATE on the file row so two concurrent GET requests cannot both download.
func (s *Service) RedeemViewOnceGrant(ctx context.Context, callerID, fileID uuid.UUID, rawGrant string) (*FileRecord, error) {
	if s.db == nil {
		return nil, errors.New("database not configured")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("files.RedeemViewOnceGrant: begin tx: %w", err)
	}
	defer tx.Rollback()

	var (
		rec                  FileRecord
		convID               *uuid.UUID
		providerNull         sql.NullString
		driveFileIDNull      sql.NullString
		driveFolderIDNull    sql.NullString
		internalFilenameNull sql.NullString
		checksumNull         sql.NullString
		storageCategoryNull  sql.NullString
		githubPathNull       sql.NullString
		statusNull           sql.NullString
	)

	err = tx.QueryRowContext(ctx, `
		SELECT id, owner_id, conversation_id, original_name, mime_type, size_bytes,
		       COALESCE(is_view_once, FALSE), consumed_at, consumed_by,
		       provider, drive_file_id, drive_folder_id, internal_filename,
		       checksum, storage_category, github_path, created_at,
		       COALESCE(status, 'active')
		FROM files WHERE id = $1
		FOR UPDATE
	`, fileID).Scan(
		&rec.ID, &rec.OwnerID, &convID,
		&rec.OriginalName, &rec.MimeType, &rec.SizeBytes,
		&rec.IsViewOnce, &rec.ConsumedAt, &rec.ConsumedBy,
		&providerNull, &driveFileIDNull, &driveFolderIDNull, &internalFilenameNull,
		&checksumNull, &storageCategoryNull, &githubPathNull, &rec.CreatedAt,
		&statusNull,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFileNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("files.RedeemViewOnceGrant: lock query: %w", err)
	}
	fileStatus := strings.TrimSpace(statusNull.String)
	if !statusNull.Valid || fileStatus != "active" {
		return nil, ErrFileNotFound
	}
	rec.Status = fileStatus
	rec.ConversationID = convID
	rec.Provider = providerNull.String
	rec.DriveFileID = driveFileIDNull.String
	rec.DriveFolderID = driveFolderIDNull.String
	rec.InternalFilename = internalFilenameNull.String
	rec.Checksum = checksumNull.String
	rec.StorageCategory = gdrive.StorageCategory(storageCategoryNull.String)
	rec.GitHubPath = githubPathNull.String

	if !rec.IsViewOnce {
		tx.Rollback() //nolint:errcheck
		return s.GetRecord(ctx, callerID, fileID)
	}

	if rec.OwnerID == callerID {
		return nil, ErrAccessDenied
	}

	if err := checkViewOnceRecipientAccessTx(ctx, tx, callerID, fileID, rec.ConversationID); err != nil {
		return nil, err
	}

	if rec.ConsumedAt == nil {
		return nil, ErrViewOnceClaimRequired
	}

	// Cross-user grant replay rejection before checking grant presence/consuming claimant's grant.
	if rec.ConsumedBy == nil || *rec.ConsumedBy != callerID {
		return nil, ErrAccessDenied
	}

	var (
		grantHash      sql.NullString
		grantExpiresAt *time.Time
		grantUsedAt    *time.Time
	)
	err = tx.QueryRowContext(ctx, `
		SELECT view_once_grant_hash, view_once_grant_expires_at, view_once_grant_used_at
		FROM files
		WHERE id = $1
	`, fileID).Scan(&grantHash, &grantExpiresAt, &grantUsedAt)
	if err != nil {
		return nil, fmt.Errorf("files.RedeemViewOnceGrant: grant lookup: %w", err)
	}

	if !grantHash.Valid || grantHash.String == "" || grantUsedAt != nil || grantExpiresAt == nil || time.Now().After(*grantExpiresAt) {
		return nil, ErrViewOnceExpired
	}

	rawGrant = strings.TrimSpace(rawGrant)
	if rawGrant == "" {
		return nil, ErrViewOnceClaimRequired
	}

	expectedHash := hashViewOnceGrant(rawGrant)
	if subtle.ConstantTimeCompare([]byte(grantHash.String), []byte(expectedHash)) != 1 {
		return nil, ErrAccessDenied
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE files
		SET view_once_grant_used_at = now()
		WHERE id = $1 AND view_once_grant_used_at IS NULL
	`, fileID)
	if err != nil {
		return nil, fmt.Errorf("files.RedeemViewOnceGrant: burn grant: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if rows == 0 {
		return nil, ErrViewOnceExpired
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("files.RedeemViewOnceGrant: commit: %w", err)
	}

	return &rec, nil
}

// GetRecordForDownload authorizes a file download, avoiding unnecessary row locks on normal files
// while strictly requiring atomic single-use grant redemption for view-once media.
func (s *Service) GetRecordForDownload(ctx context.Context, callerID, fileID uuid.UUID, viewOnceGrant string) (*FileRecord, error) {
	rec, err := s.GetRecord(ctx, callerID, fileID)
	if err == nil {
		return rec, nil
	}
	if errors.Is(err, ErrViewOnceClaimRequired) || errors.Is(err, ErrViewOnceExpired) {
		return s.RedeemViewOnceGrant(ctx, callerID, fileID, viewOnceGrant)
	}
	return nil, err
}

// StreamContent verifies file size and SHA-256 integrity and streams the content to w.
func (s *Service) StreamContent(ctx context.Context, rec *FileRecord, w io.Writer) error {
	vc, err := s.PrepareVerifiedContent(ctx, rec)
	if err != nil {
		return err
	}
	defer vc.Close()

	if _, err := io.Copy(w, vc); err != nil {
		return err
	}
	return nil
}

// UniqueSortedUUIDs deduplicates non-nil UUIDs and returns them sorted in ascending string order.
func UniqueSortedUUIDs(ids ...uuid.UUID) []uuid.UUID {
	seen := make(map[uuid.UUID]struct{}, len(ids))
	out := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if id == uuid.Nil {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func isRetryableTxError(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && (pqErr.Code == "40P01" || pqErr.Code == "40001")
}

// RunInTx executes fn within a PostgreSQL transaction, retrying on transient deadlock (40P01)
// or serialization failure (40001) up to a bounded limit. Callers must ensure fn has no external
// side effects before Commit (all broadcasts/cache invalidations run after RunInTx returns nil).
func RunInTx(ctx context.Context, database *db.DB, fn func(*sql.Tx) error) error {
	const maxAttempts = 3
	var err error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		tx, beginErr := database.BeginTx(ctx, nil)
		if beginErr != nil {
			return beginErr
		}
		if err = fn(tx); err != nil {
			_ = tx.Rollback()
			if !isRetryableTxError(err) || attempt == maxAttempts-1 {
				return err
			}
		} else {
			err = tx.Commit()
			if err == nil {
				return nil
			}
			if !isRetryableTxError(err) || attempt == maxAttempts-1 {
				return err
			}
		}
		backoff := time.Duration(10*(attempt+1)) * time.Millisecond
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
	}
	return err
}

// SetAvatar updates the user's avatar_file_id in the database after strictly verifying
// that the file exists, is active, belongs to the caller, is not attached to a conversation,
// and has a valid image MIME type. Obsolete old avatar files in Google Drive are cleaned up safely.
func (s *Service) SetAvatar(ctx context.Context, userID, fileID uuid.UUID) error {
	if s.db == nil {
		return errors.New("database not configured")
	}

	return RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		// 1. Lock the user row first (matching account erasure's users -> files lock order)
		// so concurrent SetAvatar updates serialize cleanly without losing obsolete avatar references.
		var oldAvatarID *uuid.UUID
		err := tx.QueryRowContext(ctx, "SELECT avatar_file_id FROM users WHERE id = $1 FOR UPDATE", userID).Scan(&oldAvatarID)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("user not found")
		}
		if err != nil {
			return fmt.Errorf("files.SetAvatar lock user: %w", err)
		}

		// 2. Acquire file-row FOR UPDATE locks in deterministic UUID order before validating or mutating.
		var toLock []uuid.UUID
		toLock = append(toLock, fileID)
		if oldAvatarID != nil && *oldAvatarID != uuid.Nil {
			toLock = append(toLock, *oldAvatarID)
		}
		if err := LockFilesForUpdate(ctx, tx, toLock...); err != nil {
			return err
		}

		var (
			fileOwner   uuid.UUID
			convID      *uuid.UUID
			mimeType    string
			driveFileID sql.NullString
			fileStatus  string
			isViewOnce  bool
		)
		err = tx.QueryRowContext(ctx, `
			SELECT owner_id, conversation_id, mime_type, drive_file_id, COALESCE(status, 'active'),
			       COALESCE(is_view_once, FALSE)
			FROM files
			WHERE id = $1
		`, fileID).Scan(&fileOwner, &convID, &mimeType, &driveFileID, &fileStatus, &isViewOnce)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFileNotFound
		}
		if err != nil {
			return fmt.Errorf("files.SetAvatar check file: %w", err)
		}
		if fileStatus != "active" {
			return ErrFileNotFound
		}

		if fileOwner != userID {
			return ErrAccessDenied
		}
		if convID != nil || isViewOnce {
			return ErrAccessDenied // cannot use conversation attachment or view-once file as public avatar
		}

		switch mimeType {
		case "image/jpeg", "image/png", "image/webp", "image/gif":
			// valid image
		default:
			return ErrNotAnImage
		}

		res, err := tx.ExecContext(ctx, `
			UPDATE users SET avatar_file_id = $1, updated_at = now() WHERE id = $2
		`, fileID, userID)
		if err != nil {
			return fmt.Errorf("files.SetAvatar update user: %w", err)
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if rows == 0 {
			return errors.New("user not found")
		}

		// 3. Safely queue obsolete avatar for cleanup if zero active references remain.
		if oldAvatarID != nil && *oldAvatarID != uuid.Nil && *oldAvatarID != fileID {
			hasRefs, rErr := HasActiveFileReferences(ctx, tx, *oldAvatarID)
			if rErr != nil {
				return rErr
			}
			if !hasRefs {
				var oldDriveID sql.NullString
				_ = tx.QueryRowContext(ctx, "SELECT drive_file_id FROM files WHERE id = $1", *oldAvatarID).Scan(&oldDriveID)
				if err := QueueStorageCleanup(ctx, tx, *oldAvatarID, oldDriveID.String); err != nil {
					return err
				}
			}
		}

		return nil
	})
}

// QueryRower abstracts *db.DB and *sql.Tx for shared transactional query execution.
type QueryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// HasActiveFileReferences checks whether a file is actively referenced by user avatars,
// group conversation avatars, or active message attachments.
func HasActiveFileReferences(ctx context.Context, q QueryRower, fileID uuid.UUID) (bool, error) {
	// 1. Check user avatar reference
	var userAvatarCount int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE avatar_file_id = $1`, fileID).Scan(&userAvatarCount)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !strings.Contains(err.Error(), "does not exist") {
		return false, fmt.Errorf("check user avatar reference: %w", err)
	}
	if userAvatarCount > 0 {
		return true, nil
	}

	// 2. Check group conversation avatar reference
	var convAvatarCount int
	err = q.QueryRowContext(ctx, `SELECT COUNT(*) FROM conversations WHERE avatar_file_id = $1`, fileID).Scan(&convAvatarCount)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !strings.Contains(err.Error(), "does not exist") && !strings.Contains(err.Error(), "no such column") {
		return false, fmt.Errorf("check conversation avatar reference: %w", err)
	}
	if convAvatarCount > 0 {
		return true, nil
	}

	// 3. Check active message attachment references
	var activeMsgCount int
	err = q.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM message_attachments ma
		JOIN messages m ON m.id = ma.message_id
		JOIN conversations c ON c.id = m.conversation_id
		WHERE ma.file_id = $1
		  AND m.deleted_for_all = FALSE
		  AND (m.expires_at IS NULL OR m.expires_at > now())
		  AND (
			(c.is_group = FALSE AND (
				NOT EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = m.id AND d.user_id = c.participant_a)
				OR NOT EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = m.id AND d.user_id = c.participant_b)
			))
			OR (c.is_group = TRUE AND EXISTS (
				SELECT 1 FROM conversation_participants cp
				WHERE cp.conversation_id = c.id
				  AND NOT EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = m.id AND d.user_id = cp.user_id)
			))
		  )
	`, fileID).Scan(&activeMsgCount)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !strings.Contains(err.Error(), "does not exist") && !strings.Contains(err.Error(), "no such table") {
		return false, fmt.Errorf("check message attachment references: %w", err)
	}
	if activeMsgCount > 0 {
		return true, nil
	}

	return false, nil
}

// LockFileForUpdate acquires a row-level FOR UPDATE lock on the files row within a transaction
// so concurrent attachment linking (SendMessage) and reference-count checks serialize cleanly.
func LockFileForUpdate(ctx context.Context, q QueryRower, fileID uuid.UUID) error {
	var dummy int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE`, fileID).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil && !strings.Contains(err.Error(), "does not exist") && !strings.Contains(err.Error(), "no such table") {
		return fmt.Errorf("lock file %s: %w", fileID, err)
	}
	return nil
}

// LockFilesForUpdate locks distinct non-nil file rows in deterministic ascending UUID order.
func LockFilesForUpdate(ctx context.Context, q QueryRower, fileIDs ...uuid.UUID) error {
	for _, fID := range UniqueSortedUUIDs(fileIDs...) {
		if err := LockFileForUpdate(ctx, q, fID); err != nil {
			return err
		}
	}
	return nil
}

// QueueStorageCleanup transactionally schedules a file for asynchronous Google Drive deletion.
func QueueStorageCleanup(ctx context.Context, q QueryRower, fileID uuid.UUID, driveFileID string) error {
	_, err := q.ExecContext(ctx, `UPDATE files SET status = 'pending_delete' WHERE id = $1`, fileID)
	if err != nil && !strings.Contains(err.Error(), "does not exist") && !strings.Contains(err.Error(), "no such column") {
		return fmt.Errorf("queue cleanup set status: %w", err)
	}

	if driveFileID != "" {
		_, err = q.ExecContext(ctx, `
			INSERT INTO storage_cleanup_jobs (file_id, drive_file_id, status, attempt_count, max_attempts, next_retry_at, created_at)
			SELECT $1, $2, 'pending', 0, 5, now(), now()
			WHERE NOT EXISTS (
				SELECT 1 FROM storage_cleanup_jobs WHERE file_id = $1 AND status IN ('pending', 'in_progress', 'failed')
			)
		`, fileID, driveFileID)
		if err != nil && !strings.Contains(err.Error(), "does not exist") {
			return fmt.Errorf("queue cleanup insert job: %w", err)
		}
	}
	return nil
}

// DeleteFile removes a file record and queues its associated Google Drive object for cleanup
// after strictly verifying ownership and ensuring zero active references remain.
func (s *Service) DeleteFile(ctx context.Context, callerID, fileID uuid.UUID) error {
	if s.db == nil {
		return errors.New("database not configured")
	}

	var (
		ownerID     uuid.UUID
		driveFileID sql.NullString
		status      sql.NullString
	)
	err := s.db.QueryRowContext(ctx, "SELECT owner_id, drive_file_id, COALESCE(status, 'active') FROM files WHERE id = $1", fileID).Scan(&ownerID, &driveFileID, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrFileNotFound
	}
	if err != nil {
		return fmt.Errorf("files.DeleteFile: lookup: %w", err)
	}
	if ownerID != callerID {
		return ErrAccessDenied
	}

	if status.Valid && (status.String == "pending_delete" || status.String == "deleted") {
		return nil // Idempotent
	}

	// Fast pre-check before taking locks
	hasRefs, err := HasActiveFileReferences(ctx, s.db, fileID)
	if err != nil {
		return fmt.Errorf("files.DeleteFile check references: %w", err)
	}
	if hasRefs {
		return ErrFileStillReferenced
	}

	return RunInTx(ctx, s.db, func(tx *sql.Tx) error {
		// Lock the file row before checking status and references to serialize with concurrent
		// SendMessage attachment linking, SetAvatar updates, or parallel DeleteFile calls.
		if err := LockFileForUpdate(ctx, tx, fileID); err != nil {
			return err
		}

		// Re-read status under lock in READ COMMITTED in case another transaction just queued/deleted it.
		var txStatus sql.NullString
		var txDriveID sql.NullString
		stErr := tx.QueryRowContext(ctx, "SELECT drive_file_id, COALESCE(status, 'active') FROM files WHERE id = $1", fileID).Scan(&txDriveID, &txStatus)
		if errors.Is(stErr, sql.ErrNoRows) {
			return nil // Already removed concurrently by CleanupWorker
		}
		if stErr != nil {
			return fmt.Errorf("files.DeleteFile: lock status query: %w", stErr)
		}
		if txStatus.Valid && (txStatus.String == "pending_delete" || txStatus.String == "deleted") {
			return nil // Idempotent
		}
		driveFileID = txDriveID

		// Re-verify active references under file-row lock
		hasRefsTx, err := HasActiveFileReferences(ctx, tx, fileID)
		if err != nil {
			return err
		}
		if hasRefsTx {
			return ErrFileStillReferenced
		}

		driveIDStr := ""
		if driveFileID.Valid {
			driveIDStr = driveFileID.String
		}

		return QueueStorageCleanup(ctx, tx, fileID, driveIDStr)
	})
}
