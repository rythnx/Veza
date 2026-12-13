package messaging_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
)

func waitForPGWaiter(ctx context.Context, t *testing.T, database *db.DB, minWaiters int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		err := database.QueryRowContext(ctx, `
			SELECT COUNT(*)
			FROM pg_stat_activity
			WHERE datname = current_database()
			  AND pid <> pg_backend_pid()
			  AND state = 'active'
			  AND wait_event_type = 'Lock'
			  AND wait_event IN ('transactionid', 'tuple', 'relation')
		`).Scan(&waiting)
		if err == nil && waiting >= minWaiters {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d PostgreSQL lock waiter(s)", minWaiters)
}

func sortUUIDPair(a, b uuid.UUID) (uuid.UUID, uuid.UUID) {
	s := []uuid.UUID{a, b}
	sort.Slice(s, func(i, j int) bool { return s[i].String() < s[j].String() })
	return s[0], s[1]
}

func getMessagingTestDB(t *testing.T) *db.DB {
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

func createTestUser(ctx context.Context, t *testing.T, database *db.DB) uuid.UUID {
	t.Helper()
	uid := uuid.New()
	uname := fmt.Sprintf("u_%s", uid.String()[:8])
	email := fmt.Sprintf("%s@test.com", uname)
	_, err := database.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, display_name, created_at, updated_at)
		VALUES ($1, $2, $3, 'dummyhash', $2, now(), now())
	`, uid, uname, email)
	if err != nil {
		t.Fatalf("failed to insert test user: %v", err)
	}
	return uid
}

func createTestFile(ctx context.Context, t *testing.T, database *db.DB, ownerID uuid.UUID, driveID string) uuid.UUID {
	t.Helper()
	fid := uuid.New()
	_, err := database.ExecContext(ctx, `
		INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, status, created_at)
		VALUES ($1, $2, 'attachment.pdf', 'application/pdf', 2048, 'gdrive', $3, 'active', now())
	`, fid, ownerID, driveID)
	if err != nil {
		t.Fatalf("failed to insert test file: %v", err)
	}
	return fid
}

func validCryptoParams() (string, string, string) {
	ephem := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nonce := base64.StdEncoding.EncodeToString(make([]byte, 24))
	cipher := base64.StdEncoding.EncodeToString([]byte("encrypted-payload"))
	return cipher, ephem, nonce
}

func TestMessageAttachmentLifecycle_SendAndDeleteEveryone(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)

	conv, err := svc.GetOrCreateConversation(ctx, userA, userB)
	if err != nil {
		t.Fatalf("create conversation failed: %v", err)
	}

	fileID := createTestFile(ctx, t, database, userA, "drive-att-msg-1")
	cipher, ephem, nonce := validCryptoParams()

	// 1. Send message with attachment
	msg, err := svc.SendMessage(ctx, userA, conv.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        cipher,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{fileID},
	})
	if err != nil {
		t.Fatalf("SendMessage with attachment failed: %v", err)
	}

	// Verify attachment association exists in message_attachments
	var attCount int
	err = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM message_attachments WHERE message_id = $1 AND file_id = $2", msg.ID, fileID).Scan(&attCount)
	if err != nil || attCount != 1 {
		t.Fatalf("expected 1 row in message_attachments, got %d (err: %v)", attCount, err)
	}

	// Verify file.conversation_id was bound
	var convBound *uuid.UUID
	_ = database.QueryRowContext(ctx, "SELECT conversation_id FROM files WHERE id = $1", fileID).Scan(&convBound)
	if convBound == nil || *convBound != conv.ID {
		t.Errorf("expected file conversation_id to be %s, got %v", conv.ID, convBound)
	}

	// Verify HasActiveFileReferences is true
	hasRefs, err := files.HasActiveFileReferences(ctx, database, fileID)
	if err != nil || !hasRefs {
		t.Fatalf("expected active file reference for live message attachment, got %v (err: %v)", hasRefs, err)
	}

	// 2. Direct DeleteFile by userA must be rejected with ErrFileStillReferenced
	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	filesSvc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)

	delErr := filesSvc.DeleteFile(ctx, userA, fileID)
	if !errors.Is(delErr, files.ErrFileStillReferenced) {
		t.Fatalf("expected ErrFileStillReferenced on direct file deletion, got: %v", delErr)
	}

	// 3. Delete message for everyone
	err = svc.DeleteMessage(ctx, userA, conv.ID, msg.ID, "everyone")
	if err != nil {
		t.Fatalf("DeleteMessage for everyone failed: %v", err)
	}

	// Verify message_attachments row is removed
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM message_attachments WHERE message_id = $1", msg.ID).Scan(&attCount)
	if attCount != 0 {
		t.Errorf("expected 0 message_attachments after delete for everyone, got %d", attCount)
	}

	// Verify HasActiveFileReferences is now false
	hasRefs, err = files.HasActiveFileReferences(ctx, database, fileID)
	if err != nil || hasRefs {
		t.Fatalf("expected zero file references after message deleted, got %v (err: %v)", hasRefs, err)
	}

	// Verify file is marked pending_delete and cleanup job queued
	var status string
	_ = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", fileID).Scan(&status)
	if status != "pending_delete" {
		t.Errorf("expected file status 'pending_delete', got '%s'", status)
	}

	var jobCount int
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1 AND status = 'pending'", fileID).Scan(&jobCount)
	if jobCount != 1 {
		t.Errorf("expected 1 storage cleanup job queued, got %d", jobCount)
	}
}

func TestMessageAttachmentLifecycle_SharedFileAcrossForwards(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	userC := createTestUser(ctx, t, database)

	convAB, _ := svc.GetOrCreateConversation(ctx, userA, userB)
	convBC, _ := svc.GetOrCreateConversation(ctx, userB, userC)

	sharedFileID := createTestFile(ctx, t, database, userA, "drive-shared-forward-1")
	cipher, ephem, nonce := validCryptoParams()

	// 1. User A sends file in Conv AB
	msg1, err := svc.SendMessage(ctx, userA, convAB.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        cipher,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err != nil {
		t.Fatalf("send msg1 failed: %v", err)
	}

	// 2. User B forwards same file to Conv BC
	msg2, err := svc.SendMessage(ctx, userB, convBC.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        cipher,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		IsForwarded:       true,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err != nil {
		t.Fatalf("send msg2 failed: %v", err)
	}

	// 3. User A deletes msg1 for everyone in Conv AB
	err = svc.DeleteMessage(ctx, userA, convAB.ID, msg1.ID, "everyone")
	if err != nil {
		t.Fatalf("delete msg1 failed: %v", err)
	}

	// Shared file MUST NOT be queued for deletion because msg2 in Conv BC is still referencing it!
	hasRefs, err := files.HasActiveFileReferences(ctx, database, sharedFileID)
	if err != nil || !hasRefs {
		t.Fatalf("shared file must still be actively referenced by msg2, got hasRefs=%v", hasRefs)
	}

	var status string
	_ = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", sharedFileID).Scan(&status)
	if status != "active" {
		t.Errorf("file must remain active while msg2 exists, got status '%s'", status)
	}

	// 4. User B deletes msg2 for everyone in Conv BC
	err = svc.DeleteMessage(ctx, userB, convBC.ID, msg2.ID, "everyone")
	if err != nil {
		t.Fatalf("delete msg2 failed: %v", err)
	}

	// Now zero references remain; file must be marked pending_delete and cleanup queued
	hasRefs, _ = files.HasActiveFileReferences(ctx, database, sharedFileID)
	if hasRefs {
		t.Fatalf("expected zero references after all messages deleted")
	}

	_ = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", sharedFileID).Scan(&status)
	if status != "pending_delete" {
		t.Errorf("expected status 'pending_delete' after last reference removed, got '%s'", status)
	}
}

func TestMessageAttachmentLifecycle_DeleteForMe(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)

	conv, _ := svc.GetOrCreateConversation(ctx, userA, userB)
	fileID := createTestFile(ctx, t, database, userA, "drive-delete-for-me-1")
	cipher, ephem, nonce := validCryptoParams()

	msg, err := svc.SendMessage(ctx, userA, conv.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        cipher,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{fileID},
	})
	if err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}

	// 1. User A deletes message for "me"
	err = svc.DeleteMessage(ctx, userA, conv.ID, msg.ID, "me")
	if err != nil {
		t.Fatalf("delete for me (userA) failed: %v", err)
	}

	// File MUST remain accessible and active because User B has NOT deleted it
	hasRefs, err := files.HasActiveFileReferences(ctx, database, fileID)
	if err != nil || !hasRefs {
		t.Fatalf("file must remain referenced for participant B, got hasRefs=%v", hasRefs)
	}

	var status string
	_ = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", fileID).Scan(&status)
	if status != "active" {
		t.Errorf("file status must remain active, got '%s'", status)
	}

	// 2. User B deletes message for "me"
	err = svc.DeleteMessage(ctx, userB, conv.ID, msg.ID, "me")
	if err != nil {
		t.Fatalf("delete for me (userB) failed: %v", err)
	}

	// All participants have deleted the message locally -> file is now queued for cleanup
	hasRefs, _ = files.HasActiveFileReferences(ctx, database, fileID)
	if hasRefs {
		t.Fatalf("expected zero references after all participants deleted for me")
	}

	_ = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", fileID).Scan(&status)
	if status != "pending_delete" {
		t.Errorf("expected status 'pending_delete' after both deleted for me, got '%s'", status)
	}
}

func TestDeleteConversation_CleansUpOrphanedAttachments(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)

	conv, _ := svc.GetOrCreateConversation(ctx, userA, userB)
	fileID := createTestFile(ctx, t, database, userA, "drive-conv-delete-1")
	cipher, ephem, nonce := validCryptoParams()

	_, err := svc.SendMessage(ctx, userA, conv.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        cipher,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{fileID},
	})
	if err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}

	// Delete entire conversation
	err = svc.DeleteConversation(ctx, userA, conv.ID)
	if err != nil {
		t.Fatalf("DeleteConversation failed: %v", err)
	}

	// Conversation must be gone
	var convCount int
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM conversations WHERE id = $1", conv.ID).Scan(&convCount)
	if convCount != 0 {
		t.Errorf("expected conversation deleted, got count %d", convCount)
	}

	// Attachment file must be queued for cleanup
	var status string
	_ = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", fileID).Scan(&status)
	if status != "pending_delete" {
		t.Errorf("expected file status 'pending_delete', got '%s'", status)
	}
}

func TestDeleteConversation_PreservesFilesSharedWithOtherConversations(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	userC := createTestUser(ctx, t, database)

	conv1, _ := svc.GetOrCreateConversation(ctx, userA, userB)
	conv2, _ := svc.GetOrCreateConversation(ctx, userB, userC)

	sharedFileID := createTestFile(ctx, t, database, userA, "drive-conv-shared-1")
	cipher, ephem, nonce := validCryptoParams()

	_, _ = svc.SendMessage(ctx, userA, conv1.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        cipher,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})

	_, _ = svc.SendMessage(ctx, userB, conv2.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        cipher,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		IsForwarded:       true,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})

	// Delete Conv 1
	err := svc.DeleteConversation(ctx, userA, conv1.ID)
	if err != nil {
		t.Fatalf("DeleteConversation conv1 failed: %v", err)
	}

	// Shared file MUST NOT be deleted because Conv 2 still references it!
	var status string
	_ = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", sharedFileID).Scan(&status)
	if status != "active" {
		t.Errorf("shared file must remain active after conv1 deleted, got '%s'", status)
	}
}

func TestMessageAttachmentLifecycle_ConcurrentDeletes(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)

	conv, _ := svc.GetOrCreateConversation(ctx, userA, userB)
	sharedFileID := createTestFile(ctx, t, database, userA, "drive-race-1")
	cipher, ephem, nonce := validCryptoParams()

	msg1, _ := svc.SendMessage(ctx, userA, conv.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        cipher,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	msg2, _ := svc.SendMessage(ctx, userA, conv.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        cipher,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})

	// Concurrently delete both messages
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = svc.DeleteMessage(ctx, userA, conv.ID, msg1.ID, "everyone")
	}()
	go func() {
		defer wg.Done()
		_ = svc.DeleteMessage(ctx, userA, conv.ID, msg2.ID, "everyone")
	}()
	wg.Wait()

	// Both messages deleted -> file must be pending_delete with exactly 1 pending cleanup job
	var status string
	_ = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", sharedFileID).Scan(&status)
	if status != "pending_delete" {
		t.Errorf("expected file status 'pending_delete', got '%s'", status)
	}

	var jobCount int
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1 AND status = 'pending'", sharedFileID).Scan(&jobCount)
	if jobCount != 1 {
		t.Errorf("expected exactly 1 cleanup job queued under concurrent deletes, got %d", jobCount)
	}
}

func TestMessageAttachmentLifecycle_ForwardedAccessAndIDORPrevention(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)
	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	filesSvc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	userC := createTestUser(ctx, t, database)
	attacker := createTestUser(ctx, t, database)

	convAB, _ := svc.GetOrCreateConversation(ctx, userA, userB)
	convBC, _ := svc.GetOrCreateConversation(ctx, userB, userC)
	convAttacker, _ := svc.GetOrCreateConversation(ctx, attacker, userC)

	sharedFileID := createTestFile(ctx, t, database, userA, "drive-fwd-auth-1")
	pendingFileID := createTestFile(ctx, t, database, userA, "drive-pending-1")
	_, _ = database.ExecContext(ctx, `UPDATE files SET status = 'pending_delete' WHERE id = $1`, pendingFileID)

	cipher, ephem, nonce := validCryptoParams()

	// 1. User A sends file in convAB
	_, err := svc.SendMessage(ctx, userA, convAB.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err != nil {
		t.Fatalf("send in convAB failed: %v", err)
	}

	// 2. User B forwards file to convBC -> User C must be authorized to download via GetRecord
	_, err = svc.SendMessage(ctx, userB, convBC.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce, IsForwarded: true,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err != nil {
		t.Fatalf("forward to convBC failed: %v", err)
	}

	recC, err := filesSvc.GetRecord(ctx, userC, sharedFileID)
	if err != nil || recC.ID != sharedFileID {
		t.Fatalf("forwarded recipient userC must be allowed to download sharedFileID, got err=%v", err)
	}

	// 3. Attacker (not in convAB or convBC) cannot link sharedFileID to convAttacker (IDOR blocked)
	_, err = svc.SendMessage(ctx, attacker, convAttacker.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err == nil {
		t.Fatalf("expected IDOR attempt linking another user's file to be rejected")
	}

	// 4. Linking a pending_delete file must be rejected
	_, err = svc.SendMessage(ctx, userA, convAB.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{pendingFileID},
	})
	if err == nil {
		t.Fatalf("expected linking a pending_delete file to be rejected")
	}
}

func TestMessageAttachmentLifecycle_ConcurrentForwardAndDeleteNoSpuriousCleanup(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	userC := createTestUser(ctx, t, database)

	convAB, _ := svc.GetOrCreateConversation(ctx, userA, userB)
	convBC, _ := svc.GetOrCreateConversation(ctx, userB, userC)

	sharedFileID := createTestFile(ctx, t, database, userA, "drive-concurrent-race-1")
	cipher, ephem, nonce := validCryptoParams()

	msg1, err := svc.SendMessage(ctx, userA, convAB.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        cipher,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err != nil {
		t.Fatalf("initial SendMessage failed: %v", err)
	}

	// Simulate an in-flight forward (SendMessage) holding FOR UPDATE on files(sharedFileID)
	// and inserting into message_attachments before committing.
	txForward, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txForward: %v", err)
	}
	defer txForward.Rollback()

	var ownerID uuid.UUID
	var status string
	if err := txForward.QueryRowContext(ctx, `SELECT owner_id, COALESCE(status, 'active') FROM files WHERE id = $1 FOR UPDATE`, sharedFileID).Scan(&ownerID, &status); err != nil {
		t.Fatalf("lock file in txForward: %v", err)
	}
	if status != "active" {
		t.Fatalf("expected active status, got %q", status)
	}

	msg2ID := uuid.New()
	if _, err := txForward.ExecContext(ctx, `
		INSERT INTO messages (id, conversation_id, sender_id, is_encrypted, ciphertext, ephemeral_key, nonce, is_forwarded)
		VALUES ($1, $2, $3, TRUE, $4, $5, $6, TRUE)
	`, msg2ID, convBC.ID, userB, cipher, ephem, nonce); err != nil {
		t.Fatalf("insert forwarded message: %v", err)
	}
	if _, err := txForward.ExecContext(ctx, `
		INSERT INTO message_attachments (message_id, file_id) VALUES ($1, $2)
	`, msg2ID, sharedFileID); err != nil {
		t.Fatalf("insert forwarded message_attachment: %v", err)
	}

	delErrCh := make(chan error, 1)
	go func() {
		delErrCh <- svc.DeleteMessage(ctx, userA, convAB.ID, msg1.ID, "everyone")
	}()

	// Wait deterministically via pg_stat_activity until DeleteMessage blocks on files(sharedFileID) lock.
	waitForPGWaiter(ctx, t, database, 1)

	if err := txForward.Commit(); err != nil {
		t.Fatalf("commit txForward: %v", err)
	}

	if err := <-delErrCh; err != nil {
		t.Fatalf("DeleteMessage returned error: %v", err)
	}

	var finalStatus string
	if err := database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, sharedFileID).Scan(&finalStatus); err != nil {
		t.Fatalf("query final file status: %v", err)
	}
	if finalStatus != "active" {
		t.Fatalf("race regression: expected file status 'active' after concurrent forward+delete, got %q", finalStatus)
	}

	var jobCount int
	if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1`, sharedFileID).Scan(&jobCount); err != nil {
		t.Fatalf("query cleanup jobs: %v", err)
	}
	if jobCount != 0 {
		t.Fatalf("race regression: expected 0 cleanup jobs for actively forwarded file, got %d", jobCount)
	}
}

func TestMessageAttachmentLifecycle_SendMessageLocksInSortedUUIDOrder(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	defer database.Close()
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	conv, err := svc.GetOrCreateConversation(ctx, userA, userB)
	if err != nil {
		t.Fatalf("create conversation: %v", err)
	}

	f1 := createTestFile(ctx, t, database, userA, "drive-order-1")
	f2 := createTestFile(ctx, t, database, userA, "drive-order-2")
	fileLow, fileHigh := sortUUIDPair(f1, f2)
	cipher, ephem, nonce := validCryptoParams()

	// Hold FOR UPDATE on fileLow while calling SendMessage with reversed slice [fileHigh, fileLow].
	txHold, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txHold: %v", err)
	}
	defer txHold.Rollback()

	var dummy int
	if err := txHold.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE`, fileLow).Scan(&dummy); err != nil {
		t.Fatalf("lock fileLow in txHold: %v", err)
	}

	sendErrCh := make(chan error, 1)
	var sentMsg *messaging.Message
	go func() {
		var sErr error
		sentMsg, sErr = svc.SendMessage(ctx, userA, conv.ID, messaging.SendMessageInput{
			IsEncrypted:       true,
			Ciphertext:        cipher,
			EphemeralKey:      ephem,
			Nonce:             nonce,
			AttachmentFileIDs: []uuid.UUID{fileHigh, fileLow},
		})
		sendErrCh <- sErr
	}()

	waitForPGWaiter(ctx, t, database, 1)

	// fileHigh must NOT be locked yet if SendMessage acquired locks in ascending UUID order.
	txProbe, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txProbe: %v", err)
	}
	if err := txProbe.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE NOWAIT`, fileHigh).Scan(&dummy); err != nil {
		txProbe.Rollback()
		txHold.Rollback()
		<-sendErrCh
		t.Fatalf("lock-order inversion: SendMessage locked fileHigh before blocking on fileLow: %v", err)
	}
	txProbe.Rollback()

	if err := txHold.Commit(); err != nil {
		t.Fatalf("commit txHold: %v", err)
	}
	if err := <-sendErrCh; err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}
	if sentMsg == nil || len(sentMsg.AttachmentFileIDs) != 2 {
		t.Fatalf("expected 2 linked attachments, got %+v", sentMsg)
	}

	// Concurrent multi-attachment SendMessage + DeleteMessage stress check with reversed orders (no deadlocks).
	f3 := createTestFile(ctx, t, database, userA, "drive-order-3")
	f4 := createTestFile(ctx, t, database, userA, "drive-order-4")
	fLow2, fHigh2 := sortUUIDPair(f3, f4)
	seedMsg, err := svc.SendMessage(ctx, userA, conv.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{fHigh2, fLow2},
	})
	if err != nil {
		t.Fatalf("seedMsg failed: %v", err)
	}

	const workers = 6
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			if idx == workers-1 {
				errs[idx] = svc.DeleteMessage(ctx, userA, conv.ID, seedMsg.ID, "everyone")
				return
			}
			ids := []uuid.UUID{fLow2, fHigh2}
			if idx%2 == 0 {
				ids = []uuid.UUID{fHigh2, fLow2}
			}
			_, errs[idx] = svc.SendMessage(ctx, userA, conv.ID, messaging.SendMessageInput{
				IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
				AttachmentFileIDs: ids,
			})
		}(i)
	}
	close(startCh)
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("worker %d failed under concurrent SendMessage/DeleteMessage: %v", i, e)
		}
	}
	var st3, st4 string
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, fLow2).Scan(&st3)
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, fHigh2).Scan(&st4)
	if st3 != "active" || st4 != "active" {
		t.Fatalf("files must remain active while concurrent messages exist; got %s, %s", st3, st4)
	}
}

func TestMessageAttachmentLifecycle_ConcurrentDeleteForMeQueuesCleanup(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	defer database.Close()
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	convAB, err := svc.GetOrCreateConversation(ctx, userA, userB)
	if err != nil {
		t.Fatalf("create convAB: %v", err)
	}
	cipher, ephem, nonce := validCryptoParams()

	// 1. Deterministic lock-wait proof: userA holds FOR UPDATE on messages(msg.ID) after inserting deleted_messages_for_user,
	//    while userB concurrently calls DeleteMessage(..., "me").
	file1 := createTestFile(ctx, t, database, userA, "drive-delme-det-1")
	msg1, err := svc.SendMessage(ctx, userA, convAB.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{file1},
	})
	if err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}

	txUserA, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txUserA: %v", err)
	}
	defer txUserA.Rollback()

	var dummy int
	if err := txUserA.QueryRowContext(ctx, `SELECT 1 FROM messages WHERE id = $1 FOR UPDATE`, msg1.ID).Scan(&dummy); err != nil {
		t.Fatalf("lock message row in txUserA: %v", err)
	}
	if _, err := txUserA.ExecContext(ctx, `INSERT INTO deleted_messages_for_user (user_id, message_id) VALUES ($1, $2)`, userA, msg1.ID); err != nil {
		t.Fatalf("insert deleted_messages_for_user for userA: %v", err)
	}

	delBErrCh := make(chan error, 1)
	go func() {
		delBErrCh <- svc.DeleteMessage(ctx, userB, convAB.ID, msg1.ID, "me")
	}()

	// User B's DeleteMessage("me") must block waiting on messages(msg1.ID) FOR UPDATE until txUserA commits.
	waitForPGWaiter(ctx, t, database, 1)

	if err := txUserA.Commit(); err != nil {
		t.Fatalf("commit txUserA: %v", err)
	}
	if err := <-delBErrCh; err != nil {
		t.Fatalf("userB DeleteMessage('me') failed: %v", err)
	}

	var status1 string
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, file1).Scan(&status1)
	if status1 != "pending_delete" {
		t.Fatalf("expected file1 pending_delete after concurrent DeleteMessage('me'), got %q", status1)
	}
	var jobCount1 int
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1 AND status = 'pending'`, file1).Scan(&jobCount1)
	if jobCount1 != 1 {
		t.Fatalf("expected 1 cleanup job for file1, got %d", jobCount1)
	}

	// 2. Bounded concurrent barrier rounds calling real svc.DeleteMessage("me") from both participants simultaneously.
	for round := 0; round < 10; round++ {
		fRound := createTestFile(ctx, t, database, userA, fmt.Sprintf("drive-delme-round-%d", round))
		mRound, err := svc.SendMessage(ctx, userA, convAB.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			AttachmentFileIDs: []uuid.UUID{fRound},
		})
		if err != nil {
			t.Fatalf("round %d SendMessage: %v", round, err)
		}

		startCh := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		var errA, errB error
		go func() {
			defer wg.Done()
			<-startCh
			errA = svc.DeleteMessage(ctx, userA, convAB.ID, mRound.ID, "me")
		}()
		go func() {
			defer wg.Done()
			<-startCh
			errB = svc.DeleteMessage(ctx, userB, convAB.ID, mRound.ID, "me")
		}()
		close(startCh)
		wg.Wait()
		if errA != nil || errB != nil {
			t.Fatalf("round %d concurrent DeleteMessage('me') errors: errA=%v errB=%v", round, errA, errB)
		}

		var st string
		_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, fRound).Scan(&st)
		if st != "pending_delete" {
			t.Fatalf("round %d: expected pending_delete after both deleted for me simultaneously, got %q", round, st)
		}
		var jobs int
		_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1 AND status = 'pending'`, fRound).Scan(&jobs)
		if jobs != 1 {
			t.Fatalf("round %d: expected 1 cleanup job, got %d", round, jobs)
		}
	}
}

func TestMessageAttachmentLifecycle_ConcurrentDeleteForMeAndForward(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	defer database.Close()
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	userC := createTestUser(ctx, t, database)
	convAB, _ := svc.GetOrCreateConversation(ctx, userA, userB)
	convBC, _ := svc.GetOrCreateConversation(ctx, userB, userC)

	sharedFileID := createTestFile(ctx, t, database, userA, "drive-delme-fwd-1")
	cipher, ephem, nonce := validCryptoParams()

	msg1, err := svc.SendMessage(ctx, userA, convAB.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}
	if err := svc.DeleteMessage(ctx, userA, convAB.ID, msg1.ID, "me"); err != nil {
		t.Fatalf("userA DeleteMessage('me') failed: %v", err)
	}

	// Simulate in-flight forward to convBC holding FOR UPDATE on files(sharedFileID).
	txForward, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txForward: %v", err)
	}
	defer txForward.Rollback()

	var dummy int
	if err := txForward.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE`, sharedFileID).Scan(&dummy); err != nil {
		t.Fatalf("lock file in txForward: %v", err)
	}
	msg2ID := uuid.New()
	if _, err := txForward.ExecContext(ctx, `
		INSERT INTO messages (id, conversation_id, sender_id, is_encrypted, ciphertext, ephemeral_key, nonce, is_forwarded)
		VALUES ($1, $2, $3, TRUE, $4, $5, $6, TRUE)
	`, msg2ID, convBC.ID, userB, cipher, ephem, nonce); err != nil {
		t.Fatalf("insert forwarded msg: %v", err)
	}
	if _, err := txForward.ExecContext(ctx, `
		INSERT INTO message_attachments (message_id, file_id) VALUES ($1, $2)
	`, msg2ID, sharedFileID); err != nil {
		t.Fatalf("insert forwarded attachment: %v", err)
	}

	delErrCh := make(chan error, 1)
	go func() {
		delErrCh <- svc.DeleteMessage(ctx, userB, convAB.ID, msg1.ID, "me")
	}()

	waitForPGWaiter(ctx, t, database, 1)

	if err := txForward.Commit(); err != nil {
		t.Fatalf("commit txForward: %v", err)
	}
	if err := <-delErrCh; err != nil {
		t.Fatalf("userB DeleteMessage('me') failed: %v", err)
	}

	var status string
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, sharedFileID).Scan(&status)
	if status != "active" {
		t.Fatalf("expected active after concurrent forward + delete-for-me, got %q", status)
	}
	var jobCount int
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1`, sharedFileID).Scan(&jobCount)
	if jobCount != 0 {
		t.Fatalf("expected 0 cleanup jobs, got %d", jobCount)
	}
}

func TestDeleteConversation_ConcurrentForwardAndDeleteNoSpuriousCleanup(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	defer database.Close()
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	userC := createTestUser(ctx, t, database)
	convAB, _ := svc.GetOrCreateConversation(ctx, userA, userB)
	convBC, _ := svc.GetOrCreateConversation(ctx, userB, userC)

	sharedFileID := createTestFile(ctx, t, database, userA, "drive-delconv-fwd-1")
	cipher, ephem, nonce := validCryptoParams()

	_, err := svc.SendMessage(ctx, userA, convAB.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}

	txForward, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txForward: %v", err)
	}
	defer txForward.Rollback()

	var dummy int
	if err := txForward.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE`, sharedFileID).Scan(&dummy); err != nil {
		t.Fatalf("lock file in txForward: %v", err)
	}
	msg2ID := uuid.New()
	if _, err := txForward.ExecContext(ctx, `
		INSERT INTO messages (id, conversation_id, sender_id, is_encrypted, ciphertext, ephemeral_key, nonce, is_forwarded)
		VALUES ($1, $2, $3, TRUE, $4, $5, $6, TRUE)
	`, msg2ID, convBC.ID, userB, cipher, ephem, nonce); err != nil {
		t.Fatalf("insert forwarded msg: %v", err)
	}
	if _, err := txForward.ExecContext(ctx, `
		INSERT INTO message_attachments (message_id, file_id) VALUES ($1, $2)
	`, msg2ID, sharedFileID); err != nil {
		t.Fatalf("insert forwarded attachment: %v", err)
	}

	delConvCh := make(chan error, 1)
	go func() {
		delConvCh <- svc.DeleteConversation(ctx, userA, convAB.ID)
	}()

	waitForPGWaiter(ctx, t, database, 1)

	if err := txForward.Commit(); err != nil {
		t.Fatalf("commit txForward: %v", err)
	}
	if err := <-delConvCh; err != nil {
		t.Fatalf("DeleteConversation failed: %v", err)
	}

	var status string
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, sharedFileID).Scan(&status)
	if status != "active" {
		t.Fatalf("expected active after concurrent forward + DeleteConversation, got %q", status)
	}
	var jobCount int
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1`, sharedFileID).Scan(&jobCount)
	if jobCount != 0 {
		t.Fatalf("expected 0 cleanup jobs, got %d", jobCount)
	}

	// Verify DeleteConversation locks files in sorted ascending UUID order even when fileHigh
	// is bound via files.conversation_id (ON DELETE SET NULL FK trigger).
	convDelOrd, _ := svc.GetOrCreateConversation(ctx, userA, userC)
	fA := createTestFile(ctx, t, database, userA, "drive-delconv-ord-1")
	fB := createTestFile(ctx, t, database, userA, "drive-delconv-ord-2")
	fLow, fHigh := sortUUIDPair(fA, fB)
	if _, err := svc.SendMessage(ctx, userA, convDelOrd.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{fHigh, fLow},
	}); err != nil {
		t.Fatalf("SendMessage convDelOrd: %v", err)
	}

	txHold, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txHold: %v", err)
	}
	defer txHold.Rollback()

	if err := txHold.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE`, fLow).Scan(&dummy); err != nil {
		t.Fatalf("lock fLow: %v", err)
	}

	delOrdCh := make(chan error, 1)
	go func() {
		delOrdCh <- svc.DeleteConversation(ctx, userA, convDelOrd.ID)
	}()

	waitForPGWaiter(ctx, t, database, 1)

	txProbe, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txProbe: %v", err)
	}
	if err := txProbe.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE NOWAIT`, fHigh).Scan(&dummy); err != nil {
		txProbe.Rollback()
		txHold.Rollback()
		<-delOrdCh
		t.Fatalf("DeleteConversation lock-order inversion on fHigh before fLow: %v", err)
	}
	txProbe.Rollback()

	if err := txHold.Commit(); err != nil {
		t.Fatalf("commit txHold: %v", err)
	}
	if err := <-delOrdCh; err != nil {
		t.Fatalf("DeleteConversation(convDelOrd) failed: %v", err)
	}
}

func TestMessageAttachmentLifecycle_LeaveEmptyGroupLocksAndPreservesSharedFile(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	defer database.Close()
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	userC := createTestUser(ctx, t, database)
	convOrig, _ := svc.GetOrCreateConversation(ctx, userA, userB)
	convAC, _ := svc.GetOrCreateConversation(ctx, userA, userC)

	group, err := svc.CreateGroupConversation(ctx, userA, "Ephemeral Group", []uuid.UUID{userB})
	if err != nil {
		t.Fatalf("CreateGroupConversation failed: %v", err)
	}

	sharedFileID := createTestFile(ctx, t, database, userA, "drive-leave-grp-shared")
	orphan1 := createTestFile(ctx, t, database, userA, "drive-leave-grp-orphan1")
	orphan2 := createTestFile(ctx, t, database, userA, "drive-leave-grp-orphan2")
	orphanLow, orphanHigh := sortUUIDPair(orphan1, orphan2)
	cipher, ephem, nonce := validCryptoParams()

	// Bind sharedFileID to convOrig first, forward it to group, then delete msg in convOrig
	// so files.conversation_id != group.ID (reproducing the unlocked LeaveGroup multi-forward race).
	origMsg, err := svc.SendMessage(ctx, userA, convOrig.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err != nil {
		t.Fatalf("SendMessage origMsg failed: %v", err)
	}

	_, err = svc.SendMessage(ctx, userA, group.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce, IsForwarded: true,
		AttachmentFileIDs: []uuid.UUID{sharedFileID, orphanHigh, orphanLow},
	})
	if err != nil {
		t.Fatalf("SendMessage to group failed: %v", err)
	}

	if err := svc.DeleteMessage(ctx, userA, convOrig.ID, origMsg.ID, "everyone"); err != nil {
		t.Fatalf("DeleteMessage origMsg failed: %v", err)
	}

	// userB leaves first so userA is the sole remaining owner/member.
	if err := svc.LeaveGroup(ctx, group.ID, userB); err != nil {
		t.Fatalf("userB LeaveGroup failed: %v", err)
	}

	// Simulate in-flight forward of sharedFileID into convAC holding FOR UPDATE on files(sharedFileID).
	txForward, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txForward: %v", err)
	}
	defer txForward.Rollback()

	var dummy int
	if err := txForward.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE`, sharedFileID).Scan(&dummy); err != nil {
		t.Fatalf("lock sharedFileID in txForward: %v", err)
	}
	fwdMsgID := uuid.New()
	if _, err := txForward.ExecContext(ctx, `
		INSERT INTO messages (id, conversation_id, sender_id, is_encrypted, ciphertext, ephemeral_key, nonce, is_forwarded)
		VALUES ($1, $2, $3, TRUE, $4, $5, $6, TRUE)
	`, fwdMsgID, convAC.ID, userA, cipher, ephem, nonce); err != nil {
		t.Fatalf("insert forwarded msg: %v", err)
	}
	if _, err := txForward.ExecContext(ctx, `
		INSERT INTO message_attachments (message_id, file_id) VALUES ($1, $2)
	`, fwdMsgID, sharedFileID); err != nil {
		t.Fatalf("insert forwarded attachment: %v", err)
	}

	leaveCh := make(chan error, 1)
	go func() {
		leaveCh <- svc.LeaveGroup(ctx, group.ID, userA)
	}()

	// LeaveGroup on empty group MUST block on LockFileForUpdate(sharedFileID) until txForward commits.
	waitForPGWaiter(ctx, t, database, 1)

	if err := txForward.Commit(); err != nil {
		t.Fatalf("commit txForward: %v", err)
	}
	if err := <-leaveCh; err != nil {
		t.Fatalf("userA LeaveGroup failed: %v", err)
	}

	var sharedStatus string
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, sharedFileID).Scan(&sharedStatus)
	if sharedStatus != "active" {
		t.Fatalf("sharedFileID must remain active after empty-group LeaveGroup during forward, got %q", sharedStatus)
	}
	var sharedJobs int
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1`, sharedFileID).Scan(&sharedJobs)
	if sharedJobs != 0 {
		t.Fatalf("expected 0 cleanup jobs for sharedFileID, got %d", sharedJobs)
	}

	// Unreferenced group orphans must be cleaned up.
	for _, orphanID := range []uuid.UUID{orphanLow, orphanHigh} {
		var st string
		_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, orphanID).Scan(&st)
		if st != "pending_delete" {
			t.Fatalf("expected orphan %s to be pending_delete, got %q", orphanID, st)
		}
		var jobs int
		_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1 AND status = 'pending'`, orphanID).Scan(&jobs)
		if jobs != 1 {
			t.Fatalf("expected 1 cleanup job for orphan %s, got %d", orphanID, jobs)
		}
	}
}

func TestAttachmentLifecycle_TransactionRollbackAndGroupAvatarLocking(t *testing.T) {
	database := getMessagingTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	defer database.Close()
	ctx := context.Background()

	hub := messaging.NewHub()
	svc := messaging.NewService(database, hub)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	convAB, _ := svc.GetOrCreateConversation(ctx, userA, userB)

	fileID := createTestFile(ctx, t, database, userA, "drive-rollback-1")
	cipher, ephem, nonce := validCryptoParams()

	// 1. Transaction rollback inside QueueStorageCleanup leaves no pending_delete or cleanup job.
	txRB, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txRB: %v", err)
	}
	if err := files.LockFileForUpdate(ctx, txRB, fileID); err != nil {
		t.Fatalf("LockFileForUpdate: %v", err)
	}
	if err := files.QueueStorageCleanup(ctx, txRB, fileID, "drive-rollback-1"); err != nil {
		t.Fatalf("QueueStorageCleanup: %v", err)
	}
	if err := txRB.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}

	var st string
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, fileID).Scan(&st)
	if st != "active" {
		t.Fatalf("expected active after rollback, got %q", st)
	}
	var jobCnt int
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1`, fileID).Scan(&jobCnt)
	if jobCnt != 0 {
		t.Fatalf("expected 0 cleanup jobs after rollback, got %d", jobCnt)
	}

	// Verify file can still be linked to convAB and deleted cleanly afterward.
	msg, err := svc.SendMessage(ctx, userA, convAB.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{fileID},
	})
	if err != nil || msg == nil {
		t.Fatalf("SendMessage after rollback failed: %v", err)
	}

	// 2. Group avatar update locks file row, rejects pending_delete files, and cleans up old group avatar.
	createGroupAvatarFile := func(driveID string) uuid.UUID {
		fid := uuid.New()
		_, err := database.ExecContext(ctx, `
			INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, status, created_at)
			VALUES ($1, $2, 'avatar.png', 'image/png', 1024, 'gdrive', $3, 'active', now())
		`, fid, userA, driveID)
		if err != nil {
			t.Fatalf("failed to insert group avatar file: %v", err)
		}
		return fid
	}
	oldGroupAvatar := createGroupAvatarFile("drive-grp-av-old")
	newGroupAvatar := createGroupAvatarFile("drive-grp-av-new")
	deletingGroupAvatar := createGroupAvatarFile("drive-grp-av-deleting")

	group, err := svc.CreateGroupConversationWithDetails(ctx, userA, "Avatar Group", "", &oldGroupAvatar, false, []uuid.UUID{userB})
	if err != nil {
		t.Fatalf("CreateGroupConversationWithDetails failed: %v", err)
	}

	// Mark deletingGroupAvatar pending_delete via DeleteFile
	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	filesSvc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)
	if err := filesSvc.DeleteFile(ctx, userA, deletingGroupAvatar); err != nil {
		t.Fatalf("DeleteFile(deletingGroupAvatar) failed: %v", err)
	}

	// Updating group avatar to pending_delete file must be rejected
	if _, err := svc.UpdateGroupMetadata(ctx, group.ID, userA, nil, nil, &deletingGroupAvatar, nil); err == nil {
		t.Fatalf("expected UpdateGroupMetadata to reject pending_delete avatar file")
	}

	// Updating group avatar to active file must succeed and queue old group avatar for cleanup
	updatedGroup, err := svc.UpdateGroupMetadata(ctx, group.ID, userA, nil, nil, &newGroupAvatar, nil)
	if err != nil {
		t.Fatalf("UpdateGroupMetadata with active avatar failed: %v", err)
	}
	if updatedGroup.AvatarFileID == nil || *updatedGroup.AvatarFileID != newGroupAvatar {
		t.Fatalf("expected updated avatar %s, got %v", newGroupAvatar, updatedGroup.AvatarFileID)
	}

	var oldStatus, newStatus string
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, oldGroupAvatar).Scan(&oldStatus)
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, newGroupAvatar).Scan(&newStatus)
	if oldStatus != "pending_delete" {
		t.Fatalf("expected replaced group avatar status 'pending_delete', got %q", oldStatus)
	}
	if newStatus != "active" {
		t.Fatalf("expected new group avatar status 'active', got %q", newStatus)
	}
}
