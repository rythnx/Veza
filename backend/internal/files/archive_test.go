package files_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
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

	// 4. VEZA-003: Verify deleted-for-all, deleted-for-me, and expired messages are excluded!
	deletedAllID := uuid.New()
	deletedMeID := uuid.New()
	expiredID := uuid.New()
	activeFutureID := uuid.New()

	_, err = database.ExecContext(ctx, `
		INSERT INTO messages (id, conversation_id, sender_id, ciphertext, deleted_for_all, expires_at, created_at)
		VALUES
			($1, $2, $3, 'SECRET_DELETED_FOR_ALL', TRUE, NULL, NOW()),
			($4, $2, $3, 'SECRET_DELETED_FOR_A_ONLY', FALSE, NULL, NOW()),
			($5, $2, $3, 'SECRET_EXPIRED_MSG', FALSE, NOW() - INTERVAL '5 seconds', NOW()),
			($6, $2, $3, 'ACTIVE_FUTURE_EXPIRY_MSG', FALSE, NOW() + INTERVAL '5 minutes', NOW())
	`, deletedAllID, convID, userA, deletedMeID, expiredID, activeFutureID)
	if err != nil {
		t.Fatalf("insert filtered archive test messages: %v", err)
	}
	if _, err := database.ExecContext(ctx, `
		INSERT INTO deleted_messages_for_user (user_id, message_id) VALUES ($1, $2)
	`, userA, deletedMeID); err != nil {
		t.Fatalf("insert deleted_messages_for_user: %v", err)
	}

	metaA, err := svc.ExportConversationArchive(ctx, userA, convID)
	if err != nil {
		t.Fatalf("ExportConversationArchive userA failed: %v", err)
	}
	// Expected for userA: msgID1, msgID2, activeFutureID = 3 messages
	if metaA.MessageCount != 3 {
		t.Fatalf("expected userA archive to contain 3 messages (excluding deleted_for_all, deleted_for_me, expired), got %d", metaA.MessageCount)
	}
	var bufA bytes.Buffer
	if err := mockStore.Download(ctx, metaA.DriveFileID, &bufA); err != nil {
		t.Fatalf("download userA archive: %v", err)
	}
	var archA files.ChatHistoryArchive
	if err := json.Unmarshal(bufA.Bytes(), &archA); err != nil {
		t.Fatalf("unmarshal userA archive: %v", err)
	}
	for _, m := range archA.Messages {
		if m.ID == deletedAllID || m.ID == deletedMeID || m.ID == expiredID {
			t.Fatalf("userA archive leaked forbidden message %s (envelope=%s)", m.ID, m.Envelope)
		}
	}

	// For userB: deletedMeID was only deleted for userA, so userB gets 4 messages (still excluding deletedAllID & expiredID)
	metaB, err := svc.ExportConversationArchive(ctx, userB, convID)
	if err != nil {
		t.Fatalf("ExportConversationArchive userB failed: %v", err)
	}
	if metaB.MessageCount != 4 {
		t.Fatalf("expected userB archive to contain 4 messages, got %d", metaB.MessageCount)
	}
	var bufB bytes.Buffer
	if err := mockStore.Download(ctx, metaB.DriveFileID, &bufB); err != nil {
		t.Fatalf("download userB archive: %v", err)
	}
	var archB files.ChatHistoryArchive
	if err := json.Unmarshal(bufB.Bytes(), &archB); err != nil {
		t.Fatalf("unmarshal userB archive: %v", err)
	}
	sawDeletedForAOnly := false
	for _, m := range archB.Messages {
		if m.ID == deletedAllID || m.ID == expiredID {
			t.Fatalf("userB archive leaked deleted-for-all or expired message %s", m.ID)
		}
		if m.ID == deletedMeID {
			sawDeletedForAOnly = true
		}
	}
	if !sawDeletedForAOnly {
		t.Fatal("expected userB archive to retain message only deleted for userA")
	}

	// 5. ADV-003: Exported archive belongs strictly to the exporting user (even if conv participant!)
	var storedConvID *uuid.UUID
	if err := database.QueryRowContext(ctx, `SELECT conversation_id FROM files WHERE id = $1`, metaA.ArchiveFileID).Scan(&storedConvID); err != nil {
		t.Fatalf("query stored conversation_id for archive: %v", err)
	}
	if storedConvID != nil {
		t.Fatalf("expected archive files.conversation_id to be NULL, got %v", *storedConvID)
	}
	if _, err := svc.GetRecord(ctx, userA, metaA.ArchiveFileID); err != nil {
		t.Fatalf("exporting owner userA must access own archive: %v", err)
	}
	if _, err := svc.GetRecord(ctx, userB, metaA.ArchiveFileID); !errors.Is(err, files.ErrAccessDenied) {
		t.Fatalf("ADV-003: other conversation participant userB MUST be denied access to userA archive, got %v", err)
	}
	if _, err := svc.GetRecord(ctx, nonParticipant, metaA.ArchiveFileID); !errors.Is(err, files.ErrAccessDenied) {
		t.Fatalf("ADV-003: non-participant must be denied access to archive, got %v", err)
	}
	if _, err := svc.GetRecord(ctx, uuid.Nil, metaA.ArchiveFileID); !errors.Is(err, files.ErrAccessDenied) {
		t.Fatalf("ADV-003: anonymous caller must be denied access to archive, got %v", err)
	}

	// Legacy archive row defense-in-depth: even if files.conversation_id was historically populated, CategoryChatArchives stays owner-only.
	if _, err := database.ExecContext(ctx, `UPDATE files SET conversation_id = $1 WHERE id = $2`, convID, metaA.ArchiveFileID); err != nil {
		t.Fatalf("simulate legacy archive conversation_id: %v", err)
	}
	if _, err := svc.GetRecord(ctx, userB, metaA.ArchiveFileID); !errors.Is(err, files.ErrAccessDenied) {
		t.Fatalf("ADV-003: legacy chat archive with non-nil conversation_id MUST still deny userB, got %v", err)
	}
}

func TestExportConversationArchive_MaxFileSizeLimit(t *testing.T) {
	database := getTestDB(t)
	ctx := context.Background()

	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")

	userA := uuid.New()
	userB := uuid.New()
	for _, u := range []uuid.UUID{userA, userB} {
		uname := fmt.Sprintf("archlim_%s", u.String()[:8])
		if _, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', 'User', TRUE)
			ON CONFLICT (id) DO NOTHING
		`, u, uname, uname+"@veza.test"); err != nil {
			t.Fatalf("insert test user: %v", err)
		}
	}

	convID := uuid.New()
	if _, err := database.ExecContext(ctx, `
		INSERT INTO conversations (id, is_group, participant_a, participant_b)
		VALUES ($1, FALSE, $2, $3)
	`, convID, userA, userB); err != nil {
		t.Fatalf("insert test conversation: %v", err)
	}

	// Insert ~70 KB of encrypted payloads so cumulative size exceeds both the 32 KB
	// bufio.Writer flush boundary and the 48 KB limit below.
	payload := strings.Repeat("A", 700)
	for i := 0; i < 100; i++ {
		if _, err := database.ExecContext(ctx, `
			INSERT INTO messages (id, conversation_id, sender_id, ciphertext, created_at)
			VALUES ($1, $2, $3, $4, NOW() + ($5 * INTERVAL '1 millisecond'))
		`, uuid.New(), convID, userA, payload, i); err != nil {
			t.Fatalf("insert message %d: %v", i, err)
		}
	}

	// 1. Limit > 32 KB buffer window triggers cumulative ErrFileTooLarge without creating archive DB row.
	overBufSvc := files.NewService(database, mockStore, folderMgr, 48*1024)
	if _, err := overBufSvc.ExportConversationArchive(ctx, userA, convID); !errors.Is(err, files.ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge for >48KB archive, got %v", err)
	}

	// 2. Tiny limit rejects immediately on header bytes.
	tinySvc := files.NewService(database, mockStore, folderMgr, 16)
	if _, err := tinySvc.ExportConversationArchive(ctx, userA, convID); !errors.Is(err, files.ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge when header exceeds maxFileSize, got %v", err)
	}

	var archiveCount int
	if err := database.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM files WHERE owner_id = $1 AND storage_category = 'chat_archives'
	`, userA).Scan(&archiveCount); err != nil {
		t.Fatalf("query archive file rows: %v", err)
	}
	if archiveCount != 0 {
		t.Fatalf("expected 0 uploaded archive records after ErrFileTooLarge, got %d", archiveCount)
	}

	// 3. Generous limit succeeds cleanly for all 100 messages.
	okSvc := files.NewService(database, mockStore, folderMgr, 512*1024)
	meta, err := okSvc.ExportConversationArchive(ctx, userA, convID)
	if err != nil {
		t.Fatalf("expected export within limit to succeed, got %v", err)
	}
	if meta.MessageCount != 100 {
		t.Fatalf("expected 100 exported messages, got %d", meta.MessageCount)
	}
}
