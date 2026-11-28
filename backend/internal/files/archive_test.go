package files_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
)

func getTestDB(t *testing.T) *db.DB {
	t.Helper()
	pgURL := os.Getenv("DATABASE_URL")
	if pgURL == "" {
		if _, err := os.Stat("/tmp/.s.PGSQL.5432"); err == nil {
			pgURL = "postgres://veza@/veza?host=/tmp&sslmode=disable"
		} else {
			pgURL = "postgres://veza@/veza?host=/tmp/pg_socket&sslmode=disable"
		}
	}
	database, err := db.Connect(pgURL)
	if err != nil {
		t.Skipf("Skipping DB-dependent test: cannot connect to PostgreSQL at %s: %v", pgURL, err)
		return nil
	}
	if _, err := database.RunMigrationsLocked(context.Background(), "../../migrations", true); err != nil {
		t.Fatalf("RunMigrationsLocked failed: %v", err)
	}
	return database
}

func TestExportConversationArchive(t *testing.T) {
	database := getTestDB(t)
	ctx := context.Background()

	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	svc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)

	// Create test users
	userA := uuid.New()
	userB := uuid.New()
	nonParticipant := uuid.New()

	for _, u := range []uuid.UUID{userA, userB, nonParticipant} {
		uname := fmt.Sprintf("arch_%s", u.String()[:8])
		_, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', 'User', TRUE)
			ON CONFLICT (id) DO NOTHING
		`, u, uname, uname+"@veza.test")
		if err != nil {
			t.Fatalf("failed to insert test user: %v", err)
		}
	}

	// Create direct 1:1 conversation between userA and userB
	convID := uuid.New()
	_, err := database.ExecContext(ctx, `
		INSERT INTO conversations (id, is_group, participant_a, participant_b)
		VALUES ($1, FALSE, $2, $3)
	`, convID, userA, userB)
	if err != nil {
		t.Fatalf("failed to insert test conversation: %v", err)
	}

	// Insert messages
	msgID1 := uuid.New()
	msgID2 := uuid.New()
	_, err = database.ExecContext(ctx, `
		INSERT INTO messages (id, conversation_id, sender_id, ciphertext, created_at)
		VALUES
			($1, $2, $3, 'enc_payload_hello_userB', NOW() - INTERVAL '2 minutes'),
			($4, $2, $5, 'enc_payload_hello_userA', NOW() - INTERVAL '1 minute')
	`, msgID1, convID, userA, msgID2, userB)
	if err != nil {
		t.Fatalf("failed to insert test messages: %v", err)
	}

	// 1. Non-participant access denied
	_, err = svc.ExportConversationArchive(ctx, nonParticipant, convID)
	if err == nil {
		t.Fatal("expected access denied for non-participant export, got nil")
	}

	// 2. Legitimate participant export
	meta, err := svc.ExportConversationArchive(ctx, userA, convID)
	if err != nil {
		t.Fatalf("ExportConversationArchive failed: %v", err)
	}

	if meta.Version != "veza-chat-archive-v1" {
		t.Fatalf("unexpected version: %s", meta.Version)
	}
	if meta.MessageCount != 2 {
		t.Fatalf("expected 2 messages, got %d", meta.MessageCount)
	}
	if meta.ConversationID != convID || meta.UserID != userA {
		t.Fatalf("unexpected metadata: %+v", meta)
	}
	if meta.DriveFileID == "" {
		t.Fatal("expected non-empty DriveFileID")
	}

	// 3. Verify the archive stored in Google Drive
	driveMeta, err := mockStore.GetMetadata(ctx, meta.DriveFileID)
	if err != nil {
		t.Fatalf("GetMetadata on archive file failed: %v", err)
	}
	if driveMeta.MimeType != "application/json" {
		t.Fatalf("expected application/json MIME type, got %s", driveMeta.MimeType)
	}

	// Verify archive JSON structure
	userFolders, err := folderMgr.GetOrCreateUserFolders(ctx, userA)
	if err != nil {
		t.Fatalf("failed to get user folders: %v", err)
	}
	if len(driveMeta.Parents) > 0 && driveMeta.Parents[0] != userFolders.ChatArchives {
		t.Fatalf("expected archive to be saved in ChatArchives folder %s, got %v", userFolders.ChatArchives, driveMeta.Parents)
	}

	// Verify unmarshaling archive JSON
	var buf bytes.Buffer
	if err := mockStore.Download(ctx, meta.DriveFileID, &buf); err != nil {
		t.Fatalf("Download on archive file failed: %v", err)
	}

	var archive files.ChatHistoryArchive
	if err := json.Unmarshal(buf.Bytes(), &archive); err != nil {
		t.Fatalf("failed to unmarshal archive JSON: %v", err)
	}

	if archive.FormatVersion != "veza-chat-archive-v1" {
		t.Fatalf("expected format_version 'veza-chat-archive-v1', got %s", archive.FormatVersion)
	}
	if len(archive.Messages) != 2 {
		t.Fatalf("expected 2 messages in archive, got %d", len(archive.Messages))
	}
	if archive.Messages[0].Envelope != "enc_payload_hello_userB" {
		t.Fatalf("unexpected message envelope: %s", archive.Messages[0].Envelope)
	}
}
