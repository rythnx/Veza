package files_test

// security_test.go — IDOR and access-control unit tests for the files package.
// These tests do NOT require a live PostgreSQL instance.

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
)

// TestGetRecordNilDBPanicSafe verifies that GetRecord with a nil DB does not
// silently succeed — it must return an error (or panic, caught here).
// Guards against regression where nil-DB skips the access control check.
func TestGetRecordNilDBPanicSafe(t *testing.T) {
	store := gdrive.NewMockStorageProvider(false)
	svc := files.NewService(nil, store, nil, 10*1024*1024)

	defer func() {
		if r := recover(); r != nil {
			// A panic from nil DB dereference is acceptable here — the
			// important thing is it does NOT silently return a record.
			t.Logf("GetRecord with nil DB panicked (expected): %v", r)
		}
	}()

	_, err := svc.GetRecord(context.Background(), uuid.New(), uuid.New())
	if err == nil {
		t.Error("expected error from GetRecord with nil DB, got nil — IDOR risk if nil DB is ever used in production")
	}
}

// TestUploadConversationParticipantCheck verifies that uploading a file
// associated with a conversation when the DB is nil returns an error
// rather than skipping the participant membership check.
// In production, the check is enforced by asserting participation via DB query.
func TestUploadConversationParticipantCheck(t *testing.T) {
	// A configured store so we reach the participant check.
	store := gdrive.NewMockStorageProvider(true)
	svc := files.NewService(nil, store, nil, 10*1024*1024)

	convID := uuid.New()
	ownerID := uuid.New()
	content := make([]byte, 10)

	defer func() {
		if r := recover(); r != nil {
			t.Logf("Upload with nil DB and convID panicked (expected): %v", r)
		}
	}()

	// When db is nil and convID is provided, the code should panic or error
	// before creating any file — it must NOT skip the participant check.
	_, err := svc.Upload(context.Background(), ownerID, &convID, "test.pdf", content)
	if err == nil {
		t.Error("expected error from Upload with nil DB and conversation_id; participant check was skipped — IDOR risk")
	}
}
