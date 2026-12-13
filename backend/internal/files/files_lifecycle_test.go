package files_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
)

func waitForFilesPGWaiter(ctx context.Context, t *testing.T, database *db.DB, minWaiters int) {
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

func createTestUser(ctx context.Context, t *testing.T, db files.QueryRower) uuid.UUID {
	t.Helper()
	uid := uuid.New()
	uname := fmt.Sprintf("u_%s", uid.String()[:8])
	email := fmt.Sprintf("%s@test.com", uname)
	_, err := db.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, display_name, created_at, updated_at)
		VALUES ($1, $2, $3, 'dummyhash', $2, now(), now())
	`, uid, uname, email)
	if err != nil {
		t.Fatalf("failed to insert test user: %v", err)
	}
	return uid
}

func createTestFile(ctx context.Context, t *testing.T, db files.QueryRower, ownerID uuid.UUID, driveID string) uuid.UUID {
	t.Helper()
	fid := uuid.New()
	_, err := db.ExecContext(ctx, `
		INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, status, created_at)
		VALUES ($1, $2, 'test.png', 'image/png', 1024, 'gdrive', $3, 'active', now())
	`, fid, ownerID, driveID)
	if err != nil {
		t.Fatalf("failed to insert test file: %v", err)
	}
	return fid
}

func TestHasActiveFileReferences_Avatars(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	owner := createTestUser(ctx, t, database)
	otherUser := createTestUser(ctx, t, database)
	fileID := createTestFile(ctx, t, database, owner, "drive-avatar-1")

	// Initially zero references
	hasRefs, err := files.HasActiveFileReferences(ctx, database, fileID)
	if err != nil {
		t.Fatalf("HasActiveFileReferences failed: %v", err)
	}
	if hasRefs {
		t.Errorf("expected no active references initially, got true")
	}

	// Assign as user avatar
	_, err = database.ExecContext(ctx, "UPDATE users SET avatar_file_id = $1 WHERE id = $2", fileID, otherUser)
	if err != nil {
		t.Fatalf("set user avatar failed: %v", err)
	}

	hasRefs, err = files.HasActiveFileReferences(ctx, database, fileID)
	if err != nil {
		t.Fatalf("HasActiveFileReferences failed: %v", err)
	}
	if !hasRefs {
		t.Errorf("expected active user avatar reference, got false")
	}

	// Clear user avatar
	_, _ = database.ExecContext(ctx, "UPDATE users SET avatar_file_id = NULL WHERE id = $1", otherUser)

	// Create group conversation and assign as group avatar
	convID := uuid.New()
	_, err = database.ExecContext(ctx, `
		INSERT INTO conversations (id, participant_a, participant_b, is_group, title, avatar_file_id)
		VALUES ($1, $2, $3, TRUE, 'Test Group', $4)
	`, convID, owner, otherUser, fileID)
	if err != nil {
		t.Fatalf("create group conversation failed: %v", err)
	}

	hasRefs, err = files.HasActiveFileReferences(ctx, database, fileID)
	if err != nil {
		t.Fatalf("HasActiveFileReferences failed: %v", err)
	}
	if !hasRefs {
		t.Errorf("expected active group avatar reference, got false")
	}

	// Clear group avatar
	_, _ = database.ExecContext(ctx, "UPDATE conversations SET avatar_file_id = NULL WHERE id = $1", convID)

	hasRefs, err = files.HasActiveFileReferences(ctx, database, fileID)
	if err != nil {
		t.Fatalf("HasActiveFileReferences failed: %v", err)
	}
	if hasRefs {
		t.Errorf("expected zero references after clearing avatars, got true")
	}
}

func TestDeleteFile_RefusesWhenReferenced(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	svc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	fileID := createTestFile(ctx, t, database, userA, "drive-delete-ref-1")

	// Set as user avatar
	_, _ = database.ExecContext(ctx, "UPDATE users SET avatar_file_id = $1 WHERE id = $2", fileID, userA)

	// Attempt deletion by non-owner: ErrAccessDenied
	err := svc.DeleteFile(ctx, userB, fileID)
	if !errors.Is(err, files.ErrAccessDenied) {
		t.Errorf("expected ErrAccessDenied for non-owner, got: %v", err)
	}

	// Attempt deletion by owner while actively referenced: ErrFileStillReferenced
	err = svc.DeleteFile(ctx, userA, fileID)
	if !errors.Is(err, files.ErrFileStillReferenced) {
		t.Errorf("expected ErrFileStillReferenced, got: %v", err)
	}

	// Clear avatar reference
	_, _ = database.ExecContext(ctx, "UPDATE users SET avatar_file_id = NULL WHERE id = $1", userA)

	// Deletion should now succeed and mark file pending_delete and queue job
	err = svc.DeleteFile(ctx, userA, fileID)
	if err != nil {
		t.Fatalf("DeleteFile failed when unreferenced: %v", err)
	}

	var status string
	err = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", fileID).Scan(&status)
	if err != nil {
		t.Fatalf("query file status: %v", err)
	}
	if status != "pending_delete" {
		t.Errorf("expected status 'pending_delete', got '%s'", status)
	}

	var jobCount int
	err = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1 AND status = 'pending'", fileID).Scan(&jobCount)
	if err != nil {
		t.Fatalf("query cleanup jobs: %v", err)
	}
	if jobCount != 1 {
		t.Errorf("expected 1 pending cleanup job, got %d", jobCount)
	}

	// Calling DeleteFile again should be safely idempotent
	err = svc.DeleteFile(ctx, userA, fileID)
	if err != nil {
		t.Errorf("idempotent DeleteFile should succeed, got: %v", err)
	}
}

func TestCleanupWorker_ProcessPendingJobs_Lifecycle(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	svc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)
	worker := files.NewCleanupWorker(svc)

	userA := createTestUser(ctx, t, database)
	fileID := createTestFile(ctx, t, database, userA, "drive-cleanup-worker-1")

	// Queue file for cleanup
	err := files.QueueStorageCleanup(ctx, database, fileID, "drive-cleanup-worker-1")
	if err != nil {
		t.Fatalf("QueueStorageCleanup failed: %v", err)
	}

	var jobID uuid.UUID
	err = database.QueryRowContext(ctx, "SELECT id FROM storage_cleanup_jobs WHERE drive_file_id = 'drive-cleanup-worker-1' ORDER BY created_at DESC LIMIT 1").Scan(&jobID)
	if err != nil {
		t.Fatalf("query cleanup job: %v", err)
	}

	// Drain pending cleanup batches (LIMIT 20 per tick) until our job completes.
	totalProcessed := 0
	for i := 0; i < 20; i++ {
		processed, err := worker.ProcessPendingJobs(ctx)
		if err != nil {
			t.Fatalf("ProcessPendingJobs failed: %v", err)
		}
		totalProcessed += processed
		if processed == 0 {
			break
		}
	}
	if totalProcessed < 1 {
		t.Errorf("expected at least 1 processed job, got %d", totalProcessed)
	}

	// File record should now be deleted from database
	var count int
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM files WHERE id = $1", fileID).Scan(&count)
	if count != 0 {
		t.Errorf("expected file record deleted from files table, got %d", count)
	}

	// Cleanup job should be marked completed
	var jobStatus string
	err = database.QueryRowContext(ctx, "SELECT status FROM storage_cleanup_jobs WHERE id = $1", jobID).Scan(&jobStatus)
	if err != nil {
		t.Fatalf("query cleanup job status: %v", err)
	}
	if jobStatus != "completed" {
		t.Errorf("expected job status 'completed', got '%s'", jobStatus)
	}
}

func TestCleanupWorker_RestoresFileIfReassigned(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	ctx := context.Background()

	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	svc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)
	worker := files.NewCleanupWorker(svc)

	userA := createTestUser(ctx, t, database)
	fileID := createTestFile(ctx, t, database, userA, "drive-reassigned-1")

	// Queue file for cleanup
	err := files.QueueStorageCleanup(ctx, database, fileID, "drive-reassigned-1")
	if err != nil {
		t.Fatalf("QueueStorageCleanup failed: %v", err)
	}

	// Simulate concurrent reassignment: user sets avatar to this file right before worker runs
	_, _ = database.ExecContext(ctx, "UPDATE users SET avatar_file_id = $1 WHERE id = $2", fileID, userA)

	// Drain pending cleanup batches until the reassigned job has been checked.
	totalProcessed := 0
	for i := 0; i < 20; i++ {
		processed, err := worker.ProcessPendingJobs(ctx)
		if err != nil {
			t.Fatalf("ProcessPendingJobs failed: %v", err)
		}
		totalProcessed += processed
		if processed == 0 {
			break
		}
	}
	if totalProcessed < 1 {
		t.Errorf("expected at least 1 processed job (skipped safely), got %d", totalProcessed)
	}

	// File record must still exist and status must be restored to 'active'
	var status string
	err = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", fileID).Scan(&status)
	if err != nil {
		t.Fatalf("query file status: %v", err)
	}
	if status != "active" {
		t.Errorf("expected status 'active' after reassignment abort, got '%s'", status)
	}
}

func TestSetAvatar_SerializesWithConcurrentDeleteFileAndSetAvatar(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	defer database.Close()
	ctx := context.Background()

	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	svc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)

	userA := createTestUser(ctx, t, database)

	// Subtest A: Concurrent DeleteFile commits pending_delete before SetAvatar completes -> SetAvatar must reject
	// and never point users.avatar_file_id at a pending_delete file.
	fileNew := createTestFile(ctx, t, database, userA, "drive-setav-del-1")
	txDel, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txDel: %v", err)
	}
	defer txDel.Rollback()

	if err := files.LockFileForUpdate(ctx, txDel, fileNew); err != nil {
		t.Fatalf("LockFileForUpdate: %v", err)
	}
	if err := files.QueueStorageCleanup(ctx, txDel, fileNew, "drive-setav-del-1"); err != nil {
		t.Fatalf("QueueStorageCleanup: %v", err)
	}

	setErrCh := make(chan error, 1)
	go func() {
		setErrCh <- svc.SetAvatar(ctx, userA, fileNew)
	}()

	waitForFilesPGWaiter(ctx, t, database, 1)

	if err := txDel.Commit(); err != nil {
		t.Fatalf("commit txDel: %v", err)
	}
	setErr := <-setErrCh
	if setErr == nil {
		t.Fatalf("expected SetAvatar to reject file marked pending_delete concurrently, got nil")
	}

	var currentAvatar *uuid.UUID
	_ = database.QueryRowContext(ctx, `SELECT avatar_file_id FROM users WHERE id = $1`, userA).Scan(&currentAvatar)
	if currentAvatar != nil && *currentAvatar == fileNew {
		t.Fatalf("users.avatar_file_id must not reference pending_delete file %s", fileNew)
	}

	// Subtest B: Two concurrent SetAvatar updates replacing file1 -> winner stays active, BOTH file1 and loser are queued once.
	file1 := createTestFile(ctx, t, database, userA, "drive-setav-swap-1")
	file2 := createTestFile(ctx, t, database, userA, "drive-setav-swap-2")
	file3 := createTestFile(ctx, t, database, userA, "drive-setav-swap-3")

	if err := svc.SetAvatar(ctx, userA, file1); err != nil {
		t.Fatalf("initial SetAvatar(file1) failed: %v", err)
	}

	startCh := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	var err2, err3 error
	go func() {
		defer wg.Done()
		<-startCh
		err2 = svc.SetAvatar(ctx, userA, file2)
	}()
	go func() {
		defer wg.Done()
		<-startCh
		err3 = svc.SetAvatar(ctx, userA, file3)
	}()
	close(startCh)
	wg.Wait()

	if err2 != nil || err3 != nil {
		t.Fatalf("concurrent SetAvatar swaps failed: err2=%v err3=%v", err2, err3)
	}

	var finalAvatar uuid.UUID
	if err := database.QueryRowContext(ctx, `SELECT avatar_file_id FROM users WHERE id = $1`, userA).Scan(&finalAvatar); err != nil {
		t.Fatalf("query final avatar: %v", err)
	}
	if finalAvatar != file2 && finalAvatar != file3 {
		t.Fatalf("expected winner to be file2 or file3, got %s", finalAvatar)
	}
	loser := file2
	if finalAvatar == file2 {
		loser = file3
	}

	var winStatus string
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, finalAvatar).Scan(&winStatus)
	if winStatus != "active" {
		t.Fatalf("winner avatar %s must stay active, got %q", finalAvatar, winStatus)
	}
	var winJobs int
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1`, finalAvatar).Scan(&winJobs)
	if winJobs != 0 {
		t.Fatalf("winner avatar must have 0 cleanup jobs, got %d", winJobs)
	}

	for _, obsolete := range []uuid.UUID{file1, loser} {
		var st string
		_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, obsolete).Scan(&st)
		if st != "pending_delete" {
			t.Fatalf("expected obsolete avatar %s to be pending_delete, got %q", obsolete, st)
		}
		var jobs int
		_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1 AND status = 'pending'`, obsolete).Scan(&jobs)
		if jobs != 1 {
			t.Fatalf("expected exactly 1 pending cleanup job for obsolete avatar %s, got %d", obsolete, jobs)
		}
	}
}

func TestDeleteFile_ConcurrentForwardBlocksDeletion(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		t.Skip("PostgreSQL not available")
	}
	defer database.Close()
	ctx := context.Background()

	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	svc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)

	userA := createTestUser(ctx, t, database)
	userB := createTestUser(ctx, t, database)
	convID := uuid.New()
	if _, err := database.ExecContext(ctx, `
		INSERT INTO conversations (id, is_group, participant_a, participant_b)
		VALUES ($1, FALSE, $2, $3)
	`, convID, userA, userB); err != nil {
		t.Fatalf("create conversation: %v", err)
	}

	fileID := createTestFile(ctx, t, database, userA, "drive-delfile-race-1")

	// txLink holds FOR UPDATE on files(fileID) BEFORE inserting message_attachments,
	// so DeleteFile's unlocked pre-check sees 0 refs and blocks on LockFileForUpdate(fileID).
	txLink, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin txLink: %v", err)
	}
	defer txLink.Rollback()

	if err := files.LockFileForUpdate(ctx, txLink, fileID); err != nil {
		t.Fatalf("lock file in txLink: %v", err)
	}

	delErrCh := make(chan error, 1)
	go func() {
		delErrCh <- svc.DeleteFile(ctx, userA, fileID)
	}()

	waitForFilesPGWaiter(ctx, t, database, 1)

	msgID := uuid.New()
	if _, err := txLink.ExecContext(ctx, `
		INSERT INTO messages (id, conversation_id, sender_id, is_encrypted, ciphertext, ephemeral_key, nonce)
		VALUES ($1, $2, $3, TRUE, 'Y2lwaGVy', 'ZXBoZW0=', 'bm9uY2U=')
	`, msgID, convID, userA); err != nil {
		t.Fatalf("insert message in txLink: %v", err)
	}
	if _, err := txLink.ExecContext(ctx, `
		INSERT INTO message_attachments (message_id, file_id) VALUES ($1, $2)
	`, msgID, fileID); err != nil {
		t.Fatalf("insert message_attachment in txLink: %v", err)
	}
	if err := txLink.Commit(); err != nil {
		t.Fatalf("commit txLink: %v", err)
	}

	delErr := <-delErrCh
	if !errors.Is(delErr, files.ErrFileStillReferenced) {
		t.Fatalf("expected ErrFileStillReferenced after concurrent attachment link committed, got: %v", delErr)
	}

	var status string
	_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, fileID).Scan(&status)
	if status != "active" {
		t.Fatalf("expected active status, got %q", status)
	}
	var jobCount int
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1`, fileID).Scan(&jobCount)
	if jobCount != 0 {
		t.Fatalf("expected 0 cleanup jobs, got %d", jobCount)
	}
}
