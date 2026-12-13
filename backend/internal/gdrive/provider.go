// Package gdrive provides a sovereign Google Drive cloud storage provider for VEZA.
// All operations are mediated by the VEZA backend; credentials and tokens are NEVER exposed to clients.
package gdrive

import (
	"context"
	"io"
	"time"

	"github.com/google/uuid"
)

// StorageCategory defines the purpose-based isolation folder for a file.
type StorageCategory string

const (
	CategoryProfile      StorageCategory = "profile"
	CategoryAttachments  StorageCategory = "attachments"
	CategoryGenerated    StorageCategory = "generated"
	CategoryChatArchives StorageCategory = "chat-archives"
	CategoryUserData     StorageCategory = "user-data"
)

// FileMetadata represents an object stored in Google Drive.
type FileMetadata struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	MimeType    string    `json:"mime_type"`
	SizeBytes   int64     `json:"size_bytes"`
	Checksum    string    `json:"checksum"` // MD5 / SHA-256
	CreatedTime time.Time `json:"created_time"`
	Parents     []string  `json:"parents,omitempty"`
}

// StorageProvider is the backend storage abstraction for cloud object storage.
type StorageProvider interface {
	// IsConfigured reports whether Google Drive credentials are valid and active.
	IsConfigured() bool

	// Upload streams content to Google Drive in the specified parent folder.
	Upload(ctx context.Context, folderID string, filename string, mimeType string, content io.Reader, size int64) (*FileMetadata, error)

	// Download streams file content from Google Drive to the provided writer.
	Download(ctx context.Context, fileID string, w io.Writer) error

	// Delete removes a file or folder from Google Drive.
	Delete(ctx context.Context, fileID string) error

	// GetMetadata retrieves file metadata from Google Drive without downloading content.
	GetMetadata(ctx context.Context, fileID string) (*FileMetadata, error)

	// CreateFolder creates a folder under parentFolderID.
	CreateFolder(ctx context.Context, parentFolderID string, folderName string) (string, error)

	// FindFolder searches for an existing non-trashed folder by name under parentFolderID.
	FindFolder(ctx context.Context, parentFolderID string, folderName string) (string, error)

	// Move moves an object from currentFolderID to targetFolderID.
	Move(ctx context.Context, fileID string, currentFolderID string, targetFolderID string) error

	// HealthCheck tests API connectivity, authentication validity, and storage quota.
	HealthCheck(ctx context.Context) (*HealthStatus, error)
}

// HealthStatus reports Google Drive connection health and quota usage.
type HealthStatus struct {
	Status        string `json:"status"` // "healthy" | "unconfigured" | "error"
	Email         string `json:"email,omitempty"`
	StorageQuota  int64  `json:"storage_quota_bytes,omitempty"`
	StorageUsage  int64  `json:"storage_usage_bytes,omitempty"`
	RootFolderID  string `json:"root_folder_id,omitempty"`
	UsersFolderID string `json:"users_folder_id,omitempty"`
}

// UserFolders contains the resolved Google Drive folder IDs for a specific user.
type UserFolders struct {
	UserID       uuid.UUID
	StorageID    string
	RootFolderID string
	Profile      string
	Attachments  string
	Generated    string
	ChatArchives string
	UserData     string
}
