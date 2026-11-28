package files_test

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
)

func TestFileRecordJSONOmitsInternalStorageFields(t *testing.T) {
	fileID := uuid.New()
	ownerID := uuid.New()
	now := time.Now().Truncate(time.Second)

	rec := files.FileRecord{
		ID:               fileID,
		OwnerID:          ownerID,
		OriginalName:     "secure-document.pdf",
		MimeType:         "application/pdf",
		SizeBytes:        1048576,
		Provider:         "gdrive",
		DriveFileID:      "1A2B3C4D5E6F7G8H9I_secret_drive_id",
		DriveFolderID:    "folder_id_secret_987654321",
		InternalFilename: "secret_uuid_blob.enc",
		Checksum:         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		GitHubPath:       "uploads/private/secret-repo-path/secure-document.pdf",
		CreatedAt:        now,
	}

	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("failed to marshal FileRecord: %v", err)
	}

	jsonStr := string(data)
	forbiddenTokens := []string{
		"1A2B3C4D5E6F7G8H9I_secret_drive_id",
		"folder_id_secret_987654321",
		"secret_uuid_blob.enc",
		"secret-repo-path",
		"drive_file_id",
		"drive_folder_id",
		"internal_filename",
		"github_path",
	}

	for _, token := range forbiddenTokens {
		if strings.Contains(jsonStr, token) {
			t.Errorf("CRITICAL SECURITY DEFECT: Internal storage token %q was leaked in JSON output: %s", token, jsonStr)
		}
	}

	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("failed to unmarshal FileRecord: %v", err)
	}

	if parsed["original_name"] != "secure-document.pdf" {
		t.Errorf("expected original_name 'secure-document.pdf', got %v", parsed["original_name"])
	}
}

func TestStorageFieldTagsAreOmitted(t *testing.T) {
	fields := []string{"DriveFileID", "DriveFolderID", "InternalFilename", "Checksum", "StorageCategory", "GitHubPath", "Provider"}
	for _, f := range fields {
		ft, ok := reflect.TypeOf(files.FileRecord{}).FieldByName(f)
		if !ok {
			t.Errorf("field %s not found on FileRecord", f)
			continue
		}
		if tag := ft.Tag.Get("json"); tag != "-" {
			t.Errorf("SECURITY: FileRecord.%s json tag must be \"-\" to prevent storage detail leakage; got %q", f, tag)
		}
	}
}

func TestUploadFailsWhenStorageDisabled(t *testing.T) {
	unconfiguredStore := gdrive.NewMockStorageProvider(false)
	svc := files.NewService(nil, unconfiguredStore, nil, 25*1024*1024)

	_, err := svc.Upload(context.Background(), uuid.New(), nil, "avatar.png", []byte("fake_image_content"))
	if err != files.ErrStorageDisabled {
		t.Errorf("expected ErrStorageDisabled, got: %v", err)
	}
}

func TestUploadFailsWhenFileTooLarge(t *testing.T) {
	configuredStore := gdrive.NewMockStorageProvider(true)
	maxSize := int64(100) // 100 bytes max
	svc := files.NewService(nil, configuredStore, nil, maxSize)

	largeContent := make([]byte, 200) // 200 bytes exceeds 100 bytes
	_, err := svc.Upload(context.Background(), uuid.New(), nil, "large.png", largeContent)
	if err != files.ErrFileTooLarge {
		t.Errorf("expected ErrFileTooLarge, got: %v", err)
	}
}

func TestValidateAvatarImage(t *testing.T) {
	tests := []struct {
		name     string
		content  []byte
		wantMime string
		wantErr  bool
	}{
		{
			name:     "valid PNG signature",
			content:  []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D},
			wantMime: "image/png",
			wantErr:  false,
		},
		{
			name:     "valid JPEG signature",
			content:  []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01},
			wantMime: "image/jpeg",
			wantErr:  false,
		},
		{
			name:     "valid GIF89a signature",
			content:  []byte{'G', 'I', 'F', '8', '9', 'a', 0x01, 0x00, 0x01, 0x00, 0x80, 0x00},
			wantMime: "image/gif",
			wantErr:  false,
		},
		{
			name:     "valid WebP signature",
			content:  []byte{'R', 'I', 'F', 'F', 0x24, 0x00, 0x00, 0x00, 'W', 'E', 'B', 'P', 'V', 'P', '8'},
			wantMime: "image/webp",
			wantErr:  false,
		},
		{
			name:    "PDF disguised as image rejected",
			content: append([]byte("%PDF-1.4\n"), make([]byte, 20)...),
			wantErr: true,
		},
		{
			name:    "HTML/SVG disguised as image rejected",
			content: []byte("<!DOCTYPE html><html><body>script</body></html>"),
			wantErr: true,
		},
		{
			name:    "XML disguised as image rejected",
			content: []byte("<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
			wantErr: true,
		},
		{
			name:    "ZIP archive rejected",
			content: append([]byte{'P', 'K', 0x03, 0x04}, make([]byte, 20)...),
			wantErr: true,
		},
		{
			name:    "random binary bytes rejected",
			content: []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B},
			wantErr: true,
		},
		{
			name:    "too short",
			content: []byte{0xFF, 0xD8},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotMime, err := files.ValidateAvatarImage(tc.content)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateAvatarImage() error = %v, wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && gotMime != tc.wantMime {
				t.Errorf("ValidateAvatarImage() gotMime = %q, want %q", gotMime, tc.wantMime)
			}
		})
	}
}
