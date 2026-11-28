package gdrive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/db"
)

// GitHubReader abstracts reading legacy files from GitHub during migration.
type GitHubReader interface {
	IsConfigured() bool
	StreamFile(repoPath string, w io.Writer) error
}

// MigrationItemResult tracks the migration status of a single file.
type MigrationItemResult struct {
	FileID        uuid.UUID       `json:"file_id"`
	OwnerID       uuid.UUID       `json:"owner_id"`
	OriginalName  string          `json:"original_name"`
	Category      StorageCategory `json:"category"`
	SizeBytes     int64           `json:"size_bytes"`
	GitHubPath    string          `json:"github_path"`
	DriveFileID   string          `json:"drive_file_id,omitempty"`
	DriveFolderID string          `json:"drive_folder_id,omitempty"`
	Status        string          `json:"status"` // "migrated" | "skipped" | "failed"
	Error         string          `json:"error,omitempty"`
	Checksum      string          `json:"checksum,omitempty"`
	DurationMs    int64           `json:"duration_ms"`
}

// MigrationSummary contains overall progress and telemetry of a data migration run.
type MigrationSummary struct {
	TotalCandidates int                   `json:"total_candidates"`
	MigratedCount   int                   `json:"migrated_count"`
	SkippedCount    int                   `json:"skipped_count"`
	FailedCount     int                   `json:"failed_count"`
	TotalBytes      int64                 `json:"total_bytes_migrated"`
	StartTime       time.Time             `json:"start_time"`
	EndTime         time.Time             `json:"end_time"`
	Duration        time.Duration         `json:"duration"`
	Items           []MigrationItemResult `json:"items"`
}

// Migrator coordinates safe, idempotent migration of files from GitHub to Google Drive.
type Migrator struct {
	db        *db.DB
	ghReader  GitHubReader
	provider  StorageProvider
	folderMgr *FolderManager
}

// NewMigrator creates a migration engine.
func NewMigrator(database *db.DB, ghReader GitHubReader, provider StorageProvider, folderMgr *FolderManager) *Migrator {
	return &Migrator{
		db:        database,
		ghReader:  ghReader,
		provider:  provider,
		folderMgr: folderMgr,
	}
}

// Run executes the migration plan. It is idempotent and can be safely resumed at any time.
// If optional ownerIDs are provided, it migrates files belonging to those owners.
func (m *Migrator) Run(ctx context.Context, ownerIDs ...uuid.UUID) (*MigrationSummary, error) {
	if m.db == nil {
		return nil, errors.New("database not configured")
	}
	if !m.provider.IsConfigured() {
		return nil, errors.New("gdrive provider not configured")
	}

	summary := &MigrationSummary{
		StartTime: time.Now(),
		Items:     make([]MigrationItemResult, 0),
	}

	// 1. Query files that still need migration to Google Drive
	query := `
		SELECT id, owner_id, conversation_id, original_name, mime_type, size_bytes, github_path, drive_file_id
		FROM files
		WHERE (drive_file_id IS NULL OR provider != 'gdrive')
		  AND github_path IS NOT NULL AND github_path != ''
	`
	var queryArgs []any
	if len(ownerIDs) > 0 {
		query += ` AND owner_id = $1`
		queryArgs = append(queryArgs, ownerIDs[0])
	}
	query += ` ORDER BY created_at ASC`

	rows, err := m.db.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, fmt.Errorf("query migration candidates: %w", err)
	}
	defer rows.Close()

	type candidate struct {
		id      uuid.UUID
		ownerID uuid.UUID
		convID  *uuid.UUID
		name    string
		mime    string
		size    int64
		ghPath  string
		driveID *string
	}

	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.ownerID, &c.convID, &c.name, &c.mime, &c.size, &c.ghPath, &c.driveID); err != nil {
			return nil, fmt.Errorf("scan candidate: %w", err)
		}
		candidates = append(candidates, c)
	}
	summary.TotalCandidates = len(candidates)

	if len(candidates) == 0 {
		summary.EndTime = time.Now()
		summary.Duration = summary.EndTime.Sub(summary.StartTime)
		return summary, nil
	}

	if m.ghReader == nil || !m.ghReader.IsConfigured() {
		summary.EndTime = time.Now()
		summary.Duration = summary.EndTime.Sub(summary.StartTime)
		summary.FailedCount = len(candidates)
		for _, c := range candidates {
			summary.Items = append(summary.Items, MigrationItemResult{
				FileID:       c.id,
				OwnerID:      c.ownerID,
				OriginalName: c.name,
				GitHubPath:   c.ghPath,
				Status:       "failed",
				Error:        "GitHub source repository reader is not configured; cannot fetch source blobs",
			})
		}
		return summary, fmt.Errorf("cannot migrate %d files: github source repository unconfigured", len(candidates))
	}

	// 2. Process each candidate with transactional state preservation
	for _, c := range candidates {
		itemStart := time.Now()
		itemRes := MigrationItemResult{
			FileID:       c.id,
			OwnerID:      c.ownerID,
			OriginalName: c.name,
			GitHubPath:   c.ghPath,
			SizeBytes:    c.size,
		}

		// If drive_file_id is already present and verified in Drive, skip re-uploading
		if c.driveID != nil && *c.driveID != "" {
			meta, err := m.provider.GetMetadata(ctx, *c.driveID)
			if err == nil && meta != nil {
				itemRes.Status = "skipped"
				itemRes.DriveFileID = *c.driveID
				itemRes.DurationMs = time.Since(itemStart).Milliseconds()
				summary.SkippedCount++
				summary.Items = append(summary.Items, itemRes)
				continue
			}
		}

		// Determine category
		category := CategoryAttachments
		var isAvatar bool
		_ = m.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND avatar_file_id = $2)", c.ownerID, c.id).Scan(&isAvatar)
		if isAvatar {
			category = CategoryProfile
		}
		itemRes.Category = category

		// Stream content from GitHub into memory buffer
		var buf bytes.Buffer
		if err := m.ghReader.StreamFile(c.ghPath, &buf); err != nil {
			itemRes.Status = "failed"
			itemRes.Error = fmt.Sprintf("stream from github: %v", err)
			itemRes.DurationMs = time.Since(itemStart).Milliseconds()
			summary.FailedCount++
			summary.Items = append(summary.Items, itemRes)
			log.Printf("[MIGRATION-ERROR] Failed to stream %s from GitHub: %v", c.id, err)
			continue
		}

		contentBytes := buf.Bytes()
		s256 := sha256.Sum256(contentBytes)
		calculatedChecksum := hex.EncodeToString(s256[:])
		itemRes.Checksum = calculatedChecksum

		// Resolve destination folder in Google Drive
		targetFolderID, err := m.folderMgr.ResolveFolderForCategory(ctx, c.ownerID, category)
		if err != nil {
			itemRes.Status = "failed"
			itemRes.Error = fmt.Sprintf("resolve drive folder: %v", err)
			itemRes.DurationMs = time.Since(itemStart).Milliseconds()
			summary.FailedCount++
			summary.Items = append(summary.Items, itemRes)
			continue
		}
		itemRes.DriveFolderID = targetFolderID

		// Upload to Google Drive
		internalFilename := fmt.Sprintf("%s.enc", c.id.String())
		driveMeta, err := m.provider.Upload(ctx, targetFolderID, internalFilename, c.mime, bytes.NewReader(contentBytes), int64(len(contentBytes)))
		if err != nil {
			itemRes.Status = "failed"
			itemRes.Error = fmt.Sprintf("upload to gdrive: %v", err)
			itemRes.DurationMs = time.Since(itemStart).Milliseconds()
			summary.FailedCount++
			summary.Items = append(summary.Items, itemRes)
			log.Printf("[MIGRATION-ERROR] Failed to upload %s to Google Drive: %v", c.id, err)
			continue
		}
		itemRes.DriveFileID = driveMeta.ID

		// Verify download from Google Drive
		var verifyBuf bytes.Buffer
		if err := m.provider.Download(ctx, driveMeta.ID, &verifyBuf); err != nil {
			itemRes.Status = "failed"
			itemRes.Error = fmt.Sprintf("verify download from gdrive: %v", err)
			itemRes.DurationMs = time.Since(itemStart).Milliseconds()
			summary.FailedCount++
			summary.Items = append(summary.Items, itemRes)
			_ = m.provider.Delete(ctx, driveMeta.ID)
			continue
		}

		v256 := sha256.Sum256(verifyBuf.Bytes())
		if hex.EncodeToString(v256[:]) != calculatedChecksum {
			itemRes.Status = "failed"
			itemRes.Error = "checksum verification failed after upload"
			itemRes.DurationMs = time.Since(itemStart).Milliseconds()
			summary.FailedCount++
			summary.Items = append(summary.Items, itemRes)
			_ = m.provider.Delete(ctx, driveMeta.ID)
			continue
		}

		// Update PostgreSQL record transactionally
		_, err = m.db.ExecContext(ctx, `
			UPDATE files
			SET provider = 'gdrive',
			    drive_file_id = $1,
			    drive_folder_id = $2,
			    internal_filename = $3,
			    checksum = $4,
			    storage_category = $5,
			    migration_status = 'completed',
			    updated_at = now()
			WHERE id = $6
		`, driveMeta.ID, targetFolderID, internalFilename, calculatedChecksum, string(category), c.id)
		if err != nil {
			itemRes.Status = "failed"
			itemRes.Error = fmt.Sprintf("update db record: %v", err)
			itemRes.DurationMs = time.Since(itemStart).Milliseconds()
			summary.FailedCount++
			summary.Items = append(summary.Items, itemRes)
			continue
		}

		itemRes.Status = "migrated"
		itemRes.DurationMs = time.Since(itemStart).Milliseconds()
		summary.MigratedCount++
		summary.TotalBytes += int64(len(contentBytes))
		summary.Items = append(summary.Items, itemRes)
	}

	summary.EndTime = time.Now()
	summary.Duration = summary.EndTime.Sub(summary.StartTime)
	return summary, nil
}
