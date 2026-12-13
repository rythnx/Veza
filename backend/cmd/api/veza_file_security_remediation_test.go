package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
	"github.com/rythnx/Veza/backend/internal/middleware"
)

func uploadTestFile(ctx context.Context, svc *files.Service, ownerID uuid.UUID, convID *uuid.UUID, name string, payload []byte, viewOnce bool, cat gdrive.StorageCategory) (*files.FileRecord, error) {
	return svc.UploadStream(ctx, ownerID, convID, name, bytes.NewReader(payload), int64(len(payload)), "", viewOnce, cat)
}

func TestVEZA010_DownloadIntegrityVerifiedBeforeHeaders(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "")
	filesSvc := files.NewService(database, store, folderMgr, 25*1024*1024)

	nano := time.Now().UnixNano()
	aliceID := uuid.New()
	uname := fmt.Sprintf("veza010_alice_%d", nano)
	if _, err := database.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
		VALUES ($1, $2, $3, 'hash', 'Alice', TRUE)
	`, aliceID, uname, uname+"@veza.test"); err != nil {
		t.Fatalf("insert alice: %v", err)
	}
	caller := &auth.User{ID: aliceID, Username: uname, Email: uname + "@veza.test"}

	validPayload := []byte("%PDF-1.4\nhello verified world\n")
	rec, err := uploadTestFile(ctx, filesSvc, aliceID, nil, "verified.pdf", validPayload, false, gdrive.CategoryAttachments)
	if err != nil {
		t.Fatalf("UploadStream: %v", err)
	}

	router := chi.NewRouter()
	router.Get("/api/v1/files/{fileID}", handleGetFile(filesSvc, nil, nil))

	t.Run("Valid Integrity Serves 200 With Exact Content-Length", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+rec.ID.String(), nil)
		req = req.WithContext(middleware.ContextWithUser(req.Context(), caller))
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d (%s)", rr.Code, rr.Body.String())
		}
		if !bytes.Equal(rr.Body.Bytes(), validPayload) {
			t.Fatalf("downloaded bytes mismatch: got %q, want %q", rr.Body.String(), string(validPayload))
		}
		if got := rr.Header().Get("Content-Length"); got != fmt.Sprintf("%d", len(validPayload)) {
			t.Fatalf("expected Content-Length %d, got %q", len(validPayload), got)
		}
	})

	t.Run("Tampered Storage Digest Rejected With 502 Before Headers", func(t *testing.T) {
		tamperedStore := gdrive.NewMockStorageProvider(true)
		tamperedPayload := []byte("%PDF-1.4\nhello tampered world\n") // exact same byte length, different content
		meta, err := tamperedStore.Upload(ctx, "verified.pdf", "application/pdf", "", bytes.NewReader(tamperedPayload), int64(len(tamperedPayload)))
		if err != nil {
			t.Fatalf("upload tampered payload: %v", err)
		}
		tamperedID := uuid.New()
		if _, err := database.ExecContext(ctx, `
			INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, checksum, status, created_at)
			VALUES ($1, $2, 'tampered.pdf', 'application/pdf', $3, 'gdrive', $4, $5, 'active', now())
		`, tamperedID, aliceID, int64(len(validPayload)), meta.ID, rec.Checksum); err != nil {
			t.Fatalf("insert tampered db row: %v", err)
		}

		tamperedSvc := files.NewService(database, tamperedStore, folderMgr, 25*1024*1024)
		tamperedRouter := chi.NewRouter()
		tamperedRouter.Get("/api/v1/files/{fileID}", handleGetFile(tamperedSvc, nil, nil))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+tamperedID.String(), nil)
		req = req.WithContext(middleware.ContextWithUser(req.Context(), caller))
		rr := httptest.NewRecorder()
		tamperedRouter.ServeHTTP(rr, req)

		if rr.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway on tampered checksum, got %d (%s)", rr.Code, rr.Body.String())
		}
		if bytes.Contains(rr.Body.Bytes(), []byte("tampered")) || rr.Header().Get("Content-Disposition") != "" {
			t.Fatalf("partial headers or corrupted content leaked on checksum mismatch: headers=%v body=%s", rr.Header(), rr.Body.String())
		}
	})

	t.Run("Truncated Upstream Download Rejected With 502 Before Headers", func(t *testing.T) {
		shortStore := gdrive.NewMockStorageProvider(true)
		shortPayload := []byte("%PDF-1.4\nshort")
		meta, err := shortStore.Upload(ctx, "short.pdf", "application/pdf", "", bytes.NewReader(shortPayload), int64(len(shortPayload)))
		if err != nil {
			t.Fatalf("upload short payload: %v", err)
		}
		shortID := uuid.New()
		if _, err := database.ExecContext(ctx, `
			INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, checksum, status, created_at)
			VALUES ($1, $2, 'short.pdf', 'application/pdf', $3, 'gdrive', $4, $5, 'active', now())
		`, shortID, aliceID, int64(len(validPayload)), meta.ID, rec.Checksum); err != nil {
			t.Fatalf("insert short db row: %v", err)
		}

		shortSvc := files.NewService(database, shortStore, folderMgr, 25*1024*1024)
		shortRouter := chi.NewRouter()
		shortRouter.Get("/api/v1/files/{fileID}", handleGetFile(shortSvc, nil, nil))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+shortID.String(), nil)
		req = req.WithContext(middleware.ContextWithUser(req.Context(), caller))
		rr := httptest.NewRecorder()
		shortRouter.ServeHTTP(rr, req)

		if rr.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway on truncated download, got %d (%s)", rr.Code, rr.Body.String())
		}
		if rr.Header().Get("Content-Disposition") != "" {
			t.Fatalf("expected no file headers on truncated download, got %v", rr.Header())
		}
	})

	t.Run("ZeroByteOversizedUpstreamRejectedBeforeTempSpill", func(t *testing.T) {
		overflowMock := gdrive.NewMockStorageProvider(true)
		extraPayload := []byte("should-never-spill-for-zero-byte-file")
		meta, upErr := overflowMock.Upload(ctx, "overflow.bin", "application/octet-stream", "f", bytes.NewReader(extraPayload), int64(len(extraPayload)))
		if upErr != nil {
			t.Fatalf("mock upload: %v", upErr)
		}

		// Record SizeBytes=0 in PostgreSQL while storage attempts to return non-empty bytes
		emptySha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		zeroID := uuid.New()
		if _, err := database.ExecContext(ctx, `
			INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, checksum, status, created_at)
			VALUES ($1, $2, 'zero.txt', 'text/plain', 0, 'gdrive', $3, $4, 'active', now())
		`, zeroID, aliceID, meta.ID, emptySha); err != nil {
			t.Fatalf("insert zero-byte db row: %v", err)
		}

		zeroSvc := files.NewService(database, overflowMock, folderMgr, 25*1024*1024)
		zeroRouter := chi.NewRouter()
		zeroRouter.Get("/api/v1/files/{fileID}", handleGetFile(zeroSvc, nil, nil))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+zeroID.String(), nil)
		req = req.WithContext(middleware.ContextWithUser(req.Context(), caller))
		rr := httptest.NewRecorder()
		zeroRouter.ServeHTTP(rr, req)

		if rr.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway when upstream streams data for 0-byte record, got %d (%s)", rr.Code, rr.Body.String())
		}

		// Valid true 0-byte file succeeds without error
		trueZeroMeta, _ := overflowMock.Upload(ctx, "truezero.txt", "text/plain", "f", bytes.NewReader(nil), 0)
		trueZeroID := uuid.New()
		if _, err := database.ExecContext(ctx, `
			INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, checksum, status, created_at)
			VALUES ($1, $2, 'truezero.txt', 'text/plain', 0, 'gdrive', $3, $4, 'active', now())
		`, trueZeroID, aliceID, trueZeroMeta.ID, emptySha); err != nil {
			t.Fatalf("insert true-zero db row: %v", err)
		}
		reqOK := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+trueZeroID.String(), nil)
		reqOK = reqOK.WithContext(middleware.ContextWithUser(reqOK.Context(), caller))
		rrOK := httptest.NewRecorder()
		zeroRouter.ServeHTTP(rrOK, reqOK)
		if rrOK.Code != http.StatusOK || rrOK.Body.Len() != 0 {
			t.Fatalf("expected 200 OK empty body for true 0-byte file, got %d len=%d", rrOK.Code, rrOK.Body.Len())
		}
	})
}

func TestVEZA011_And_Phase2EF_FileAuthorizationAndGroupAvatars(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "")
	filesSvc := files.NewService(database, store, folderMgr, 25*1024*1024)
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)

	nano := time.Now().UnixNano()
	createUser := func(tag string) *auth.User {
		uid := uuid.New()
		uname := fmt.Sprintf("fsec_%s_%d", tag, nano)
		email := uname + "@veza.test"
		if _, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', $4, TRUE)
		`, uid, uname, email, uname); err != nil {
			t.Fatalf("create user %s: %v", tag, err)
		}
		return &auth.User{ID: uid, Username: uname, Email: email}
	}

	alice := createUser("alice")
	bob := createUser("bob")
	charlie := createUser("charlie")

	convAB, err := msgSvc.GetOrCreateConversation(ctx, alice.ID, bob.ID)
	if err != nil {
		t.Fatalf("create DM AB: %v", err)
	}
	convAC, err := msgSvc.GetOrCreateConversation(ctx, alice.ID, charlie.ID)
	if err != nil {
		t.Fatalf("create DM AC: %v", err)
	}

	pngBytes := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde")
	ephem := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nonce := base64.StdEncoding.EncodeToString(make([]byte, 24))
	cipher := base64.StdEncoding.EncodeToString([]byte("secret-media"))

	t.Run("Phase2E_DeletedAndExpiredAttachmentsCannotFallbackToConversation", func(t *testing.T) {
		attRec, err := uploadTestFile(ctx, filesSvc, alice.ID, &convAB.ID, "dm.png", pngBytes, false, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload DM attachment: %v", err)
		}
		msgAB, err := msgSvc.SendMessage(ctx, alice.ID, convAB.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			AttachmentFileIDs: []uuid.UUID{attRec.ID},
		})
		if err != nil {
			t.Fatalf("SendMessage AB: %v", err)
		}

		// Forward / attach same file to convAC as well.
		msgAC, err := msgSvc.SendMessage(ctx, alice.ID, convAC.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			AttachmentFileIDs: []uuid.UUID{attRec.ID},
		})
		if err != nil {
			t.Fatalf("SendMessage AC: %v", err)
		}
		_ = msgAC

		// Delete message for me (Alice only).
		if err := msgSvc.DeleteMessage(ctx, alice.ID, convAB.ID, msgAB.ID, "me"); err != nil {
			t.Fatalf("DeleteMessage me: %v", err)
		}
		// Bob (in convAB) still sees it; Charlie (in convAC) still sees it; Alice still has msgAC in convAC!
		if _, err := filesSvc.GetRecord(ctx, bob.ID, attRec.ID); err != nil {
			t.Fatalf("Bob should still access active attachment in convAB: %v", err)
		}

		// Delete convAC message for everyone, then verify Charlie loses access while Bob retains convAB access.
		if err := msgSvc.DeleteMessage(ctx, alice.ID, convAC.ID, msgAC.ID, "everyone"); err != nil {
			t.Fatalf("DeleteMessage AC everyone: %v", err)
		}
		if _, err := filesSvc.GetRecord(ctx, charlie.ID, attRec.ID); !errors.Is(err, files.ErrAccessDenied) {
			t.Fatalf("Charlie should be denied after convAC deletion, got: %v", err)
		}
		if _, err := filesSvc.GetRecord(ctx, alice.ID, attRec.ID); !errors.Is(err, files.ErrAccessDenied) {
			t.Fatalf("Alice should be denied after deleting convAB for herself and convAC for everyone, got: %v", err)
		}
		if _, err := filesSvc.GetRecord(ctx, bob.ID, attRec.ID); err != nil {
			t.Fatalf("Bob should still access convAB attachment: %v", err)
		}

		// Expire convAB message directly (simulating expired timer before ExpirationWorker sweep).
		if _, err := database.ExecContext(ctx, `UPDATE messages SET expires_at = now() - interval '1 minute' WHERE id = $1`, msgAB.ID); err != nil {
			t.Fatalf("expire msgAB: %v", err)
		}
		if _, err := filesSvc.GetRecord(ctx, bob.ID, attRec.ID); !errors.Is(err, files.ErrAccessDenied) {
			t.Fatalf("Phase 2E bypass: Bob accessed expired attachment via conversation_id fallback! got: %v", err)
		}
	})

	t.Run("Phase2E_ViewOnceRejectsDeletedAndExpiredMessages", func(t *testing.T) {
		voRec, err := uploadTestFile(ctx, filesSvc, alice.ID, &convAB.ID, "vo.png", pngBytes, true, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload view-once: %v", err)
		}
		msgVO, err := msgSvc.SendMessage(ctx, alice.ID, convAB.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			AttachmentFileIDs: []uuid.UUID{voRec.ID},
		})
		if err != nil {
			t.Fatalf("SendMessage VO: %v", err)
		}
		if err := msgSvc.DeleteMessage(ctx, alice.ID, convAB.ID, msgVO.ID, "everyone"); err != nil {
			t.Fatalf("DeleteMessage VO: %v", err)
		}
		if _, err := filesSvc.ClaimViewOnce(ctx, bob.ID, voRec.ID); !errors.Is(err, files.ErrFileNotFound) && !errors.Is(err, files.ErrAccessDenied) {
			t.Fatalf("expected ErrFileNotFound or ErrAccessDenied claiming deleted view-once attachment, got: %v", err)
		}

		// Expired disappearing view-once (status still active prior to ExpirationWorker tick) must fail closed with ErrAccessDenied.
		voExpRec, err := uploadTestFile(ctx, filesSvc, alice.ID, &convAB.ID, "vo_exp.png", pngBytes, true, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload expiring view-once: %v", err)
		}
		msgExpVO, err := msgSvc.SendMessage(ctx, alice.ID, convAB.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			AttachmentFileIDs: []uuid.UUID{voExpRec.ID},
		})
		if err != nil {
			t.Fatalf("SendMessage expiring VO: %v", err)
		}
		if _, err := database.ExecContext(ctx, `UPDATE messages SET expires_at = now() - interval '1 minute' WHERE id = $1`, msgExpVO.ID); err != nil {
			t.Fatalf("expire view-once message: %v", err)
		}
		if _, err := filesSvc.ClaimViewOnce(ctx, bob.ID, voExpRec.ID); !errors.Is(err, files.ErrAccessDenied) {
			t.Fatalf("expected ErrAccessDenied claiming expired view-once attachment, got: %v", err)
		}
	})

	t.Run("Phase2F_GroupAvatarAuthAndOwnershipEnforcement", func(t *testing.T) {
		pubAvatar, err := uploadTestFile(ctx, filesSvc, alice.ID, nil, "pub_grp.png", pngBytes, false, gdrive.CategoryProfile)
		if err != nil {
			t.Fatalf("upload pub group avatar: %v", err)
		}
		privAvatar, err := uploadTestFile(ctx, filesSvc, alice.ID, nil, "priv_grp.png", pngBytes, false, gdrive.CategoryProfile)
		if err != nil {
			t.Fatalf("upload priv group avatar: %v", err)
		}
		bobsSecretFile, err := uploadTestFile(ctx, filesSvc, bob.ID, nil, "bob_secret.png", pngBytes, false, gdrive.CategoryProfile)
		if err != nil {
			t.Fatalf("upload bob secret file: %v", err)
		}
		dmAttachment, err := uploadTestFile(ctx, filesSvc, alice.ID, &convAB.ID, "dm_att.png", pngBytes, false, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload dm attachment: %v", err)
		}

		// Attacker Alice cannot use Bob's standalone file OR DM attachment as group avatar.
		if _, err := msgSvc.CreateGroupConversationWithDetails(ctx, alice.ID, "Stolen Avatar Group", "", &bobsSecretFile.ID, true, []uuid.UUID{bob.ID}); !errors.Is(err, messaging.ErrInvalidGroupAvatar) {
			t.Fatalf("expected ErrInvalidGroupAvatar for foreign file ID, got: %v", err)
		}
		if _, err := msgSvc.CreateGroupConversationWithDetails(ctx, alice.ID, "DM Leak Group", "", &dmAttachment.ID, true, []uuid.UUID{bob.ID}); !errors.Is(err, messaging.ErrInvalidGroupAvatar) {
			t.Fatalf("expected ErrInvalidGroupAvatar for conversation-scoped file ID, got: %v", err)
		}

		// HTTP handler must reject malformed avatar_file_id with 400 Bad Request.
		router := chi.NewRouter()
		router.Post("/api/v1/conversations/group", handleCreateGroupConversation(msgSvc))
		badReq := httptest.NewRequest(http.MethodPost, "/api/v1/conversations/group", strings.NewReader(`{"title":"Bad Avatar","is_public":true,"avatar_file_id":"not-a-uuid","participant_ids":[]}`))
		badReq = badReq.WithContext(middleware.ContextWithUser(badReq.Context(), alice))
		badRec := httptest.NewRecorder()
		router.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for malformed avatar_file_id, got %d (%s)", badRec.Code, badRec.Body.String())
		}

		// Create legitimate public & private groups.
		if _, err := msgSvc.CreateGroupConversationWithDetails(ctx, alice.ID, "Public Av Group", "", &pubAvatar.ID, true, []uuid.UUID{bob.ID}); err != nil {
			t.Fatalf("create public group: %v", err)
		}
		if _, err := msgSvc.CreateGroupConversationWithDetails(ctx, alice.ID, "Private Av Group", "", &privAvatar.ID, false, []uuid.UUID{bob.ID}); err != nil {
			t.Fatalf("create private group: %v", err)
		}

		// Public group avatar is accessible to Charlie and anonymous callers.
		if _, err := filesSvc.GetRecord(ctx, charlie.ID, pubAvatar.ID); err != nil {
			t.Fatalf("Charlie should view public group avatar: %v", err)
		}
		if _, err := filesSvc.GetRecord(ctx, uuid.Nil, pubAvatar.ID); err != nil {
			t.Fatalf("Anonymous should view public group avatar: %v", err)
		}

		// Private group avatar is accessible to Bob (member) but denied to Charlie (outsider) & anonymous.
		if _, err := filesSvc.GetRecord(ctx, bob.ID, privAvatar.ID); err != nil {
			t.Fatalf("Member Bob should view private group avatar: %v", err)
		}
		if _, err := filesSvc.GetRecord(ctx, charlie.ID, privAvatar.ID); !errors.Is(err, files.ErrAccessDenied) {
			t.Fatalf("Non-member Charlie should be denied private group avatar, got: %v", err)
		}
		if _, err := filesSvc.GetRecord(ctx, uuid.Nil, privAvatar.ID); !errors.Is(err, files.ErrAccessDenied) {
			t.Fatalf("Anonymous should be denied private group avatar, got: %v", err)
		}
	})

	t.Run("VEZA011_PendingDeleteAndCleanupRestoration", func(t *testing.T) {
		tmpRec, err := uploadTestFile(ctx, filesSvc, alice.ID, &convAB.ID, "pending.png", pngBytes, false, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload pending file: %v", err)
		}
		// Attach active message first, then mark file pending_delete and verify GetRecord fails closed
		// and CleanupWorker atomically detects the active reference and restores 'active'.
		if _, err := msgSvc.SendMessage(ctx, alice.ID, convAB.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			AttachmentFileIDs: []uuid.UUID{tmpRec.ID},
		}); err != nil {
			t.Fatalf("attach active message: %v", err)
		}
		if _, err := database.ExecContext(ctx, `UPDATE files SET status = 'pending_delete' WHERE id = $1`, tmpRec.ID); err != nil {
			t.Fatalf("set pending_delete: %v", err)
		}
		if _, err := filesSvc.GetRecord(ctx, alice.ID, tmpRec.ID); !errors.Is(err, files.ErrFileNotFound) {
			t.Fatalf("expected ErrFileNotFound for pending_delete file, got: %v", err)
		}
		if err := filesSvc.DeleteFile(ctx, alice.ID, tmpRec.ID); err != nil {
			t.Fatalf("idempotent DeleteFile on pending_delete failed: %v", err)
		}

		// Drain any prior cleanup jobs before scheduling ours, then verify atomic restoration.
		worker := files.NewCleanupWorker(filesSvc)
		for i := 0; i < 50; i++ {
			n, _ := worker.ProcessPendingJobs(ctx)
			if n == 0 {
				break
			}
		}

		jobID := uuid.New()
		if _, err := database.ExecContext(ctx, `
			INSERT INTO storage_cleanup_jobs (id, file_id, drive_file_id, status)
			VALUES ($1, $2, $3, 'pending')
		`, jobID, tmpRec.ID, tmpRec.DriveFileID); err != nil {
			t.Fatalf("insert cleanup job: %v", err)
		}

		processed, procErr := worker.ProcessPendingJobs(ctx)
		if procErr != nil || processed < 1 {
			t.Fatalf("expected CleanupWorker to process job %s cleanly, got n=%d err=%v", jobID, processed, procErr)
		}

		var restoredStatus string
		var jobStatus string
		_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, tmpRec.ID).Scan(&restoredStatus)
		_ = database.QueryRowContext(ctx, `SELECT status FROM storage_cleanup_jobs WHERE id = $1`, jobID).Scan(&jobStatus)
		if restoredStatus != "active" || jobStatus != "completed" {
			t.Fatalf("expected file status 'active' and job 'completed', got file=%q job=%q", restoredStatus, jobStatus)
		}
	})
}

func TestADV001_ViewOnce_ConcurrentGrantAndForwardEnforcement(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "")
	filesSvc := files.NewService(database, store, folderMgr, 25*1024*1024)
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)

	nano := time.Now().UnixNano()
	aliceID := uuid.New()
	bobID := uuid.New()
	charlieID := uuid.New()
	for i, uid := range []uuid.UUID{aliceID, bobID, charlieID} {
		uname := fmt.Sprintf("adv001_%d_%d", nano, i)
		if _, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', 'User', TRUE)
		`, uid, uname, uname+"@veza.test"); err != nil {
			t.Fatalf("insert user %d: %v", i, err)
		}
	}

	groupConv, err := msgSvc.CreateGroupConversation(ctx, aliceID, "ADV001 ViewOnce Group", []uuid.UUID{bobID, charlieID})
	if err != nil {
		t.Fatalf("CreateGroupConversation: %v", err)
	}
	otherConv, err := msgSvc.GetOrCreateConversation(ctx, bobID, charlieID)
	if err != nil {
		t.Fatalf("GetOrCreateConversation: %v", err)
	}

	cipher := base64.StdEncoding.EncodeToString([]byte("ciphertext-payload"))
	ephem := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	nonce := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 24))
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R'}

	r := chi.NewRouter()
	r.Post("/api/v1/files/{fileID}/consume", handleConsumeViewOnce(filesSvc, msgSvc, hub))
	r.Get("/api/v1/files/{fileID}", handleGetFile(filesSvc, msgSvc, hub))

	t.Run("ConcurrentConsumeAndConcurrentGrantRedemption", func(t *testing.T) {
		voRec, err := uploadTestFile(ctx, filesSvc, aliceID, &groupConv.ID, "vo.png", pngBytes, true, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload vo: %v", err)
		}
		voMsg, err := msgSvc.SendMessage(ctx, aliceID, groupConv.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			IsViewOnce:        true,
			AttachmentFileIDs: []uuid.UUID{voRec.ID},
		})
		if err != nil {
			t.Fatalf("send vo msg: %v", err)
		}

		// Bare GET without grant must fail closed with 403
		bareReq := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+voRec.ID.String(), nil)
		bareReq = bareReq.WithContext(middleware.ContextWithUser(bareReq.Context(), &auth.User{ID: bobID}))
		bareRR := httptest.NewRecorder()
		r.ServeHTTP(bareRR, bareReq)
		if bareRR.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on bare GET before consume, got %d (%s)", bareRR.Code, bareRR.Body.String())
		}

		// Parallel consume attempts by Bob -> strictly 1 succeeds with 200 and yields a grant; rest get 410
		const workers = 10
		startConsume := make(chan struct{})
		var wg sync.WaitGroup
		var mu sync.Mutex
		okCount, goneCount := 0, 0
		var winningGrant string
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startConsume
				req := httptest.NewRequest(http.MethodPost, "/api/v1/files/"+voRec.ID.String()+"/consume", nil)
				req = req.WithContext(middleware.ContextWithUser(req.Context(), &auth.User{ID: bobID}))
				rr := httptest.NewRecorder()
				r.ServeHTTP(rr, req)
				mu.Lock()
				defer mu.Unlock()
				switch rr.Code {
				case http.StatusOK:
					okCount++
					var res struct {
						DownloadGrant string `json:"download_grant"`
					}
					if err := json.Unmarshal(rr.Body.Bytes(), &res); err == nil {
						winningGrant = res.DownloadGrant
					}
				case http.StatusGone:
					goneCount++
				default:
					t.Errorf("unexpected status from concurrent consume: %d (%s)", rr.Code, rr.Body.String())
				}
			}()
		}
		close(startConsume)
		wg.Wait()

		if okCount != 1 || goneCount != workers-1 || winningGrant == "" {
			t.Fatalf("expected strictly 1 consume success + %d Gone, got ok=%d gone=%d grant=%q", workers-1, okCount, goneCount, winningGrant)
		}

		// Message row in PostgreSQL MUST reflect consumption for reload durability
		var msgConsumedAt *time.Time
		if err := database.QueryRowContext(ctx, `SELECT view_once_consumed_at FROM messages WHERE id = $1`, voMsg.ID).Scan(&msgConsumedAt); err != nil || msgConsumedAt == nil {
			t.Fatalf("expected messages.view_once_consumed_at to be populated after consume, got %v err=%v", msgConsumedAt, err)
		}

		// Cross-user replay of Bob's grant by Charlie -> strictly 403, must NOT consume Bob's valid grant!
		stolenReq := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+voRec.ID.String(), nil)
		stolenReq.Header.Set("X-Veza-View-Once-Grant", winningGrant)
		stolenReq = stolenReq.WithContext(middleware.ContextWithUser(stolenReq.Context(), &auth.User{ID: charlieID}))
		stolenRR := httptest.NewRecorder()
		r.ServeHTTP(stolenRR, stolenReq)
		if stolenRR.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden on cross-user grant replay, got %d (%s)", stolenRR.Code, stolenRR.Body.String())
		}

		// Parallel GET attempts by Bob with the same valid grant -> strictly 1 succeeds, rest get 410
		startGet := make(chan struct{})
		okGet, goneGet := 0, 0
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startGet
				req := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+voRec.ID.String(), nil)
				req.Header.Set("X-Veza-View-Once-Grant", winningGrant)
				req = req.WithContext(middleware.ContextWithUser(req.Context(), &auth.User{ID: bobID}))
				rr := httptest.NewRecorder()
				r.ServeHTTP(rr, req)
				mu.Lock()
				defer mu.Unlock()
				switch rr.Code {
				case http.StatusOK:
					okGet++
					if !bytes.Equal(rr.Body.Bytes(), pngBytes) {
						t.Errorf("view-once downloaded payload mismatch")
					}
				case http.StatusGone:
					goneGet++
				default:
					t.Errorf("unexpected status from concurrent granted GET: %d (%s)", rr.Code, rr.Body.String())
				}
			}()
		}
		close(startGet)
		wg.Wait()

		if okGet != 1 || goneGet != workers-1 {
			t.Fatalf("expected strictly 1 granted download success + %d Gone, got ok=%d gone=%d", workers-1, okGet, goneGet)
		}
	})

	t.Run("FailedDriveDownloadLeavesTerminalConsumedState", func(t *testing.T) {
		voRec, err := uploadTestFile(ctx, filesSvc, aliceID, &groupConv.ID, "corrupt_vo.png", pngBytes, true, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload corrupt vo: %v", err)
		}
		// Corrupt upstream storage checksum so PrepareVerifiedContent fails 502 after grant redemption
		if _, err := database.ExecContext(ctx, `UPDATE files SET checksum = '0000000000000000000000000000000000000000000000000000000000000000' WHERE id = $1`, voRec.ID); err != nil {
			t.Fatalf("corrupt checksum: %v", err)
		}

		consumeReq := httptest.NewRequest(http.MethodPost, "/api/v1/files/"+voRec.ID.String()+"/consume", nil)
		consumeReq = consumeReq.WithContext(middleware.ContextWithUser(consumeReq.Context(), &auth.User{ID: bobID}))
		consumeRR := httptest.NewRecorder()
		r.ServeHTTP(consumeRR, consumeReq)
		if consumeRR.Code != http.StatusOK {
			t.Fatalf("expected 200 on consume, got %d", consumeRR.Code)
		}
		var res struct {
			DownloadGrant string `json:"download_grant"`
		}
		_ = json.Unmarshal(consumeRR.Body.Bytes(), &res)

		failReq := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+voRec.ID.String(), nil)
		failReq.Header.Set("X-Veza-View-Once-Grant", res.DownloadGrant)
		failReq = failReq.WithContext(middleware.ContextWithUser(failReq.Context(), &auth.User{ID: bobID}))
		failRR := httptest.NewRecorder()
		r.ServeHTTP(failRR, failReq)
		if failRR.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway on corrupted stream, got %d (%s)", failRR.Code, failRR.Body.String())
		}

		// Retry with the same grant MUST fail closed with 410 Gone (not reusable)
		retryReq := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+voRec.ID.String(), nil)
		retryReq.Header.Set("X-Veza-View-Once-Grant", res.DownloadGrant)
		retryReq = retryReq.WithContext(middleware.ContextWithUser(retryReq.Context(), &auth.User{ID: bobID}))
		retryRR := httptest.NewRecorder()
		r.ServeHTTP(retryRR, retryReq)
		if retryRR.Code != http.StatusGone {
			t.Fatalf("expected 410 Gone after failed download grant redemption, got %d (%s)", retryRR.Code, retryRR.Body.String())
		}
	})

	t.Run("ViewOnceCannotBeForwardedOrReattached", func(t *testing.T) {
		voRec, err := uploadTestFile(ctx, filesSvc, aliceID, &groupConv.ID, "nofwd.png", pngBytes, true, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload vo: %v", err)
		}
		if _, err := msgSvc.SendMessage(ctx, aliceID, groupConv.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			IsViewOnce:        true,
			AttachmentFileIDs: []uuid.UUID{voRec.ID},
		}); err != nil {
			t.Fatalf("initial send vo: %v", err)
		}

		// 1. Recipient Bob attempts to forward view-once file -> rejected
		_, err = msgSvc.SendMessage(ctx, bobID, otherConv.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			IsForwarded:       true,
			AttachmentFileIDs: []uuid.UUID{voRec.ID},
		})
		if !errors.Is(err, messaging.ErrViewOnceCannotForward) {
			t.Fatalf("expected ErrViewOnceCannotForward when forwarding view-once attachment, got: %v", err)
		}

		// 2. Recipient Bob attempts to re-attach view-once file while spoofing IsViewOnce=false, IsForwarded=false -> rejected
		_, err = msgSvc.SendMessage(ctx, bobID, otherConv.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			AttachmentFileIDs: []uuid.UUID{voRec.ID},
		})
		if !errors.Is(err, messaging.ErrViewOnceCannotForward) {
			t.Fatalf("expected ErrViewOnceCannotForward when re-attaching view-once attachment, got: %v", err)
		}

		// 3. Even original sender Alice cannot attach the same view-once file to a second message
		_, err = msgSvc.SendMessage(ctx, aliceID, groupConv.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			IsViewOnce:        true,
			AttachmentFileIDs: []uuid.UUID{voRec.ID},
		})
		if !errors.Is(err, messaging.ErrViewOnceCannotForward) {
			t.Fatalf("expected ErrViewOnceCannotForward on sender re-attaching same view-once file, got: %v", err)
		}
	})

	t.Run("OrdinarySelfFileRejectedForViewOnceAndValidPreserved", func(t *testing.T) {
		ordRec, err := uploadTestFile(ctx, filesSvc, aliceID, &groupConv.ID, "ordinary.png", pngBytes, false, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload ordinary file: %v", err)
		}

		// 1. Service-level rejection when sender attaches own ordinary (is_view_once=false) file as IsViewOnce=true
		_, err = msgSvc.SendMessage(ctx, aliceID, groupConv.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			IsViewOnce:        true,
			AttachmentFileIDs: []uuid.UUID{ordRec.ID},
		})
		if !errors.Is(err, messaging.ErrInvalidViewOnceAttachment) {
			t.Fatalf("expected ErrInvalidViewOnceAttachment for sender ordinary file with IsViewOnce=true, got: %v", err)
		}

		// 2. HTTP boundary check -> 400 Bad Request and 0 persisted message_attachments rows for ordRec
		msgRouter := chi.NewRouter()
		msgRouter.Post("/api/v1/conversations/{convID}/messages", handleSendMessage(msgSvc))
		reqBody, _ := json.Marshal(map[string]any{
			"is_encrypted":        true,
			"ciphertext":          cipher,
			"ephemeral_key":       ephem,
			"nonce":               nonce,
			"is_view_once":        true,
			"attachment_file_ids": []uuid.UUID{ordRec.ID},
		})
		httpReq := httptest.NewRequest(http.MethodPost, "/api/v1/conversations/"+groupConv.ID.String()+"/messages", bytes.NewReader(reqBody))
		httpReq = httpReq.WithContext(middleware.ContextWithUser(httpReq.Context(), &auth.User{ID: aliceID}))
		httpRR := httptest.NewRecorder()
		msgRouter.ServeHTTP(httpRR, httpReq)
		if httpRR.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request for self-file IsViewOnce mismatch, got %d (%s)", httpRR.Code, httpRR.Body.String())
		}

		var linkCount int
		if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM message_attachments WHERE file_id = $1`, ordRec.ID).Scan(&linkCount); err != nil || linkCount != 0 {
			t.Fatalf("expected 0 message_attachments rows for rejected ordinary file, got %d err=%v", linkCount, err)
		}

		// 3. Mixed view-once + ordinary attachments must also be rejected cleanly
		voRecMix, err := uploadTestFile(ctx, filesSvc, aliceID, &groupConv.ID, "vo_mix.png", pngBytes, true, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload vo mix file: %v", err)
		}
		_, err = msgSvc.SendMessage(ctx, aliceID, groupConv.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			IsViewOnce:        true,
			AttachmentFileIDs: []uuid.UUID{voRecMix.ID, ordRec.ID},
		})
		if !errors.Is(err, messaging.ErrInvalidViewOnceAttachment) {
			t.Fatalf("expected ErrInvalidViewOnceAttachment for mixed attachments, got: %v", err)
		}

		// 4. Legitimate sender-owned unconsumed view-once file succeeds with consistent metadata and single-use download
		validMsg, err := msgSvc.SendMessage(ctx, aliceID, groupConv.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			IsViewOnce:        true,
			AttachmentFileIDs: []uuid.UUID{voRecMix.ID},
		})
		if err != nil {
			t.Fatalf("expected valid view-once message send to succeed, got: %v", err)
		}
		if !validMsg.IsViewOnce {
			t.Fatalf("expected validMsg.IsViewOnce=true")
		}
		_, grant, err := filesSvc.ClaimViewOnceWithGrant(ctx, bobID, voRecMix.ID)
		if err != nil || grant == "" {
			t.Fatalf("expected legitimate view-once claim to succeed, got grant=%q err=%v", grant, err)
		}
		rec, err := filesSvc.GetRecordForDownload(ctx, bobID, voRecMix.ID, grant)
		if err != nil || rec.ID != voRecMix.ID {
			t.Fatalf("expected legitimate single-use download grant to redeem cleanly, got rec=%v err=%v", rec, err)
		}
	})

	t.Run("EmptyAttachmentRejectedForViewOnceAndOrdinaryTextPreserved", func(t *testing.T) {
		msgRouter := chi.NewRouter()
		msgRouter.Post("/api/v1/conversations/{convID}/messages", handleSendMessage(msgSvc))
		postMsg := func(body map[string]any) *httptest.ResponseRecorder {
			t.Helper()
			reqBody, _ := json.Marshal(body)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/conversations/"+groupConv.ID.String()+"/messages", bytes.NewReader(reqBody))
			req = req.WithContext(middleware.ContextWithUser(req.Context(), &auth.User{ID: aliceID}))
			rr := httptest.NewRecorder()
			msgRouter.ServeHTTP(rr, req)
			return rr
		}

		var msgsBefore, attLinksBefore int
		if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE conversation_id = $1`, groupConv.ID).Scan(&msgsBefore); err != nil {
			t.Fatalf("count messages before: %v", err)
		}
		if err := database.QueryRowContext(ctx, `
			SELECT COUNT(*)
			FROM message_attachments ma
			JOIN messages m ON m.id = ma.message_id
			WHERE m.conversation_id = $1
		`, groupConv.ID).Scan(&attLinksBefore); err != nil {
			t.Fatalf("count message_attachments before: %v", err)
		}

		// 1. Service-level rejection when IsViewOnce=true has zero attachments (nil and empty slice)
		for name, ids := range map[string][]uuid.UUID{"nil": nil, "empty": {}} {
			if _, err := msgSvc.SendMessage(ctx, aliceID, groupConv.ID, messaging.SendMessageInput{
				IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
				IsViewOnce:        true,
				AttachmentFileIDs: ids,
			}); !errors.Is(err, messaging.ErrInvalidViewOnceAttachment) {
				t.Fatalf("(%s) expected ErrInvalidViewOnceAttachment for IsViewOnce=true with zero attachments, got: %v", name, err)
			}
		}

		// 2. HTTP boundary returns 400 Bad Request for omitted and empty attachment_file_ids
		for _, payload := range []map[string]any{
			{
				"is_encrypted": true, "ciphertext": cipher, "ephemeral_key": ephem, "nonce": nonce,
				"is_view_once": true,
			},
			{
				"is_encrypted": true, "ciphertext": cipher, "ephemeral_key": ephem, "nonce": nonce,
				"is_view_once": true, "attachment_file_ids": []string{},
			},
		} {
			if rr := postMsg(payload); rr.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 Bad Request for is_view_once=true without attachments, got %d (%s)", rr.Code, rr.Body.String())
			}
		}

		// 3. Invalid requests must not insert any message or attachment records
		var msgsAfterReject, attLinksAfterReject int
		_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE conversation_id = $1`, groupConv.ID).Scan(&msgsAfterReject)
		_ = database.QueryRowContext(ctx, `
			SELECT COUNT(*)
			FROM message_attachments ma
			JOIN messages m ON m.id = ma.message_id
			WHERE m.conversation_id = $1
		`, groupConv.ID).Scan(&attLinksAfterReject)
		if msgsAfterReject != msgsBefore || attLinksAfterReject != attLinksBefore {
			t.Fatalf("rejected empty view-once requests mutated DB: messages %d->%d attachments %d->%d", msgsBefore, msgsAfterReject, attLinksBefore, attLinksAfterReject)
		}

		// 4. Ordinary messages without attachments remain valid (service + HTTP)
		if ordMsg, err := msgSvc.SendMessage(ctx, aliceID, groupConv.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		}); err != nil || ordMsg.IsViewOnce {
			t.Fatalf("expected ordinary text SendMessage to succeed with IsViewOnce=false, got msg=%+v err=%v", ordMsg, err)
		}
		if rrOrd := postMsg(map[string]any{
			"is_encrypted": true, "ciphertext": cipher, "ephemeral_key": ephem, "nonce": nonce,
		}); rrOrd.Code != http.StatusCreated {
			t.Fatalf("expected 201 Created for ordinary message without attachments, got %d (%s)", rrOrd.Code, rrOrd.Body.String())
		}

		// 5. IsViewOnce=true with a valid view-once attachment still succeeds via HTTP
		voRecValid, err := uploadTestFile(ctx, filesSvc, aliceID, &groupConv.ID, "valid_vo.png", pngBytes, true, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload valid view-once file: %v", err)
		}
		if rrVO := postMsg(map[string]any{
			"is_encrypted": true, "ciphertext": cipher, "ephemeral_key": ephem, "nonce": nonce,
			"is_view_once": true, "attachment_file_ids": []uuid.UUID{voRecValid.ID},
		}); rrVO.Code != http.StatusCreated {
			t.Fatalf("expected 201 Created for valid view-once message with attachment, got %d (%s)", rrVO.Code, rrVO.Body.String())
		}
	})
}

func TestADV006_DownloadSemaphoreTimeout(t *testing.T) {
	// Occupy all 16 download semaphore slots and verify a timed-out download returns 408 Request Timeout
	for i := 0; i < cap(downloadSemaphore); i++ {
		downloadSemaphore <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(downloadSemaphore); i++ {
			<-downloadSemaphore
		}
	}()

	handler := handleGetFile(nil, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+uuid.New().String(), nil).WithContext(ctx)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusRequestTimeout {
		t.Fatalf("expected 408 Request Timeout when download semaphore is saturated, got %d (%s)", rr.Code, rr.Body.String())
	}
}

func TestPriority5_EditMessageValidationAndHTTPErrorMappings(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "")
	filesSvc := files.NewService(database, store, folderMgr, 25*1024*1024)
	hub := messaging.NewHub()
	defer hub.Close()
	msgSvc := messaging.NewService(database, hub)

	nano := time.Now().UnixNano()
	aliceID := uuid.New()
	bobID := uuid.New()
	outsiderID := uuid.New()
	for i, uid := range []uuid.UUID{aliceID, bobID, outsiderID} {
		uname := fmt.Sprintf("p5edit_%d_%d", nano, i)
		if _, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', 'User', TRUE)
		`, uid, uname, uname+"@veza.test"); err != nil {
			t.Fatalf("insert user %d: %v", i, err)
		}
	}

	conv, err := msgSvc.GetOrCreateConversation(ctx, aliceID, bobID)
	if err != nil {
		t.Fatalf("GetOrCreateConversation: %v", err)
	}

	cipher1 := base64.StdEncoding.EncodeToString([]byte("initial-ciphertext"))
	cipherEdit := base64.StdEncoding.EncodeToString([]byte("updated-ciphertext"))
	ephem := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	nonce := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 24))
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R'}

	normalMsg, err := msgSvc.SendMessage(ctx, aliceID, conv.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher1, EphemeralKey: ephem, Nonce: nonce,
	})
	if err != nil {
		t.Fatalf("send normal msg: %v", err)
	}

	ordinaryFile, err := uploadTestFile(ctx, filesSvc, aliceID, &conv.ID, "doc.png", pngBytes, false, gdrive.CategoryAttachments)
	if err != nil {
		t.Fatalf("upload ordinary file: %v", err)
	}
	voFile, err := uploadTestFile(ctx, filesSvc, aliceID, &conv.ID, "secret.png", pngBytes, true, gdrive.CategoryAttachments)
	if err != nil {
		t.Fatalf("upload view-once file: %v", err)
	}
	voMsg, err := msgSvc.SendMessage(ctx, aliceID, conv.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher1, EphemeralKey: ephem, Nonce: nonce,
		IsViewOnce:        true,
		AttachmentFileIDs: []uuid.UUID{voFile.ID},
	})
	if err != nil {
		t.Fatalf("send view-once msg: %v", err)
	}

	deletedMsg, err := msgSvc.SendMessage(ctx, aliceID, conv.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher1, EphemeralKey: ephem, Nonce: nonce,
	})
	if err != nil {
		t.Fatalf("send deleted msg candidate: %v", err)
	}
	if err := msgSvc.DeleteMessage(ctx, aliceID, conv.ID, deletedMsg.ID, "everyone"); err != nil {
		t.Fatalf("delete msg for everyone: %v", err)
	}

	expiredMsg, err := msgSvc.SendMessage(ctx, aliceID, conv.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher1, EphemeralKey: ephem, Nonce: nonce,
	})
	if err != nil {
		t.Fatalf("send expired msg candidate: %v", err)
	}
	if _, err := database.ExecContext(ctx, `UPDATE messages SET expires_at = now() - interval '1 minute' WHERE id = $1`, expiredMsg.ID); err != nil {
		t.Fatalf("expire msg: %v", err)
	}

	r := chi.NewRouter()
	r.Post("/api/v1/conversations/{convID}/messages", handleSendMessage(msgSvc))
	r.Patch("/api/v1/conversations/{convID}/messages/{msgID}", handleEditMessage(msgSvc))

	doJSONReq := func(method, path string, userID uuid.UUID, body any) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req = req.WithContext(middleware.ContextWithUser(req.Context(), &auth.User{ID: userID}))
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		return rr
	}

	assertNoInternalErrorLeak := func(t *testing.T, body string) {
		t.Helper()
		lower := strings.ToLower(body)
		for _, bad := range []string{"sql", "pq:", "select ", "update ", "database"} {
			if strings.Contains(lower, bad) {
				t.Fatalf("HTTP error body leaked internal detail %q: %s", bad, body)
			}
		}
	}

	t.Run("ServiceAndHTTPRejectUnsupportedAttachmentsAndIsViewOnceEdits", func(t *testing.T) {
		if _, err := msgSvc.EditMessage(ctx, aliceID, conv.ID, normalMsg.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipherEdit, EphemeralKey: ephem, Nonce: nonce,
			AttachmentFileIDs: []uuid.UUID{ordinaryFile.ID},
		}); !errors.Is(err, messaging.ErrEditAttachmentsUnsupported) {
			t.Fatalf("expected ErrEditAttachmentsUnsupported, got: %v", err)
		}

		if _, err := msgSvc.EditMessage(ctx, aliceID, conv.ID, normalMsg.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipherEdit, EphemeralKey: ephem, Nonce: nonce,
			IsViewOnce:        true,
			AttachmentFileIDs: []uuid.UUID{ordinaryFile.ID, voFile.ID},
		}); !errors.Is(err, messaging.ErrInvalidViewOnceAttachment) {
			t.Fatalf("expected ErrInvalidViewOnceAttachment for IsViewOnce on edit, got: %v", err)
		}

		if _, err := msgSvc.EditMessage(ctx, aliceID, conv.ID, voMsg.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipherEdit, EphemeralKey: ephem, Nonce: nonce,
		}); !errors.Is(err, messaging.ErrCannotEditViewOnce) {
			t.Fatalf("expected ErrCannotEditViewOnce for editing view-once message, got: %v", err)
		}

		rrAtt := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+conv.ID.String()+"/messages/"+normalMsg.ID.String(), aliceID, map[string]any{
			"ciphertext":          cipherEdit,
			"ephemeral_key":       ephem,
			"nonce":               nonce,
			"attachment_file_ids": []string{ordinaryFile.ID.String()},
		})
		if rrAtt.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting attachment_file_ids on HTTP edit, got %d (%s)", rrAtt.Code, rrAtt.Body.String())
		}

		rrVOFlag := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+conv.ID.String()+"/messages/"+normalMsg.ID.String(), aliceID, map[string]any{
			"ciphertext":    cipherEdit,
			"ephemeral_key": ephem,
			"nonce":         nonce,
			"is_view_once":  true,
		})
		if rrVOFlag.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting is_view_once on HTTP edit, got %d (%s)", rrVOFlag.Code, rrVOFlag.Body.String())
		}

		rrVOMsg := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+conv.ID.String()+"/messages/"+voMsg.ID.String(), aliceID, map[string]any{
			"ciphertext":    cipherEdit,
			"ephemeral_key": ephem,
			"nonce":         nonce,
		})
		if rrVOMsg.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden editing existing view-once message, got %d (%s)", rrVOMsg.Code, rrVOMsg.Body.String())
		}

		// Confirm neither ciphertext was mutated
		var gotNormal, gotVO string
		if err := database.QueryRowContext(ctx, `SELECT ciphertext FROM messages WHERE id = $1`, normalMsg.ID).Scan(&gotNormal); err != nil || gotNormal != cipher1 {
			t.Fatalf("normalMsg mutated despite rejected edits: got=%q err=%v", gotNormal, err)
		}
		if err := database.QueryRowContext(ctx, `SELECT ciphertext FROM messages WHERE id = $1`, voMsg.ID).Scan(&gotVO); err != nil || gotVO != cipher1 {
			t.Fatalf("voMsg mutated despite rejected edit: got=%q err=%v", gotVO, err)
		}
	})

	t.Run("HTTPErrorMappingsForEditAndSend", func(t *testing.T) {
		validEditBody := map[string]any{"ciphertext": cipherEdit, "ephemeral_key": ephem, "nonce": nonce}

		rrMissingConv := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+uuid.New().String()+"/messages/"+normalMsg.ID.String(), aliceID, validEditBody)
		if rrMissingConv.Code != http.StatusNotFound {
			t.Fatalf("expected 404 missing conversation on edit, got %d (%s)", rrMissingConv.Code, rrMissingConv.Body.String())
		}

		rrMissingMsg := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+conv.ID.String()+"/messages/"+uuid.New().String(), aliceID, validEditBody)
		if rrMissingMsg.Code != http.StatusNotFound {
			t.Fatalf("expected 404 missing message on edit, got %d (%s)", rrMissingMsg.Code, rrMissingMsg.Body.String())
		}

		rrOutsider := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+conv.ID.String()+"/messages/"+normalMsg.ID.String(), outsiderID, validEditBody)
		if rrOutsider.Code != http.StatusForbidden {
			t.Fatalf("expected 403 non-participant on edit, got %d (%s)", rrOutsider.Code, rrOutsider.Body.String())
		}

		rrNonSender := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+conv.ID.String()+"/messages/"+normalMsg.ID.String(), bobID, validEditBody)
		if rrNonSender.Code != http.StatusForbidden {
			t.Fatalf("expected 403 non-sender on edit, got %d (%s)", rrNonSender.Code, rrNonSender.Body.String())
		}

		rrDeleted := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+conv.ID.String()+"/messages/"+deletedMsg.ID.String(), aliceID, validEditBody)
		if rrDeleted.Code != http.StatusConflict {
			t.Fatalf("expected 409 Conflict editing deleted message, got %d (%s)", rrDeleted.Code, rrDeleted.Body.String())
		}
		assertNoInternalErrorLeak(t, rrDeleted.Body.String())

		rrExpired := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+conv.ID.String()+"/messages/"+expiredMsg.ID.String(), aliceID, validEditBody)
		if rrExpired.Code != http.StatusGone {
			t.Fatalf("expected 410 Gone editing expired message, got %d (%s)", rrExpired.Code, rrExpired.Body.String())
		}
		assertNoInternalErrorLeak(t, rrExpired.Body.String())

		// Send validation mappings (missing conversation, invalid reply, missing attachment)
		rrSendMissingConv := doJSONReq(http.MethodPost, "/api/v1/conversations/"+uuid.New().String()+"/messages", aliceID, map[string]any{
			"is_encrypted": true, "ciphertext": cipher1, "ephemeral_key": ephem, "nonce": nonce,
		})
		if rrSendMissingConv.Code != http.StatusNotFound {
			t.Fatalf("expected 404 missing conversation on send, got %d (%s)", rrSendMissingConv.Code, rrSendMissingConv.Body.String())
		}
		rrSendBadReply := doJSONReq(http.MethodPost, "/api/v1/conversations/"+conv.ID.String()+"/messages", aliceID, map[string]any{
			"is_encrypted": true, "ciphertext": cipher1, "ephemeral_key": ephem, "nonce": nonce,
			"reply_to_id": uuid.New().String(),
		})
		if rrSendBadReply.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid reply_to_id on send, got %d (%s)", rrSendBadReply.Code, rrSendBadReply.Body.String())
		}
		rrSendBadAtt := doJSONReq(http.MethodPost, "/api/v1/conversations/"+conv.ID.String()+"/messages", aliceID, map[string]any{
			"is_encrypted": true, "ciphertext": cipher1, "ephemeral_key": ephem, "nonce": nonce,
			"attachment_file_ids": []string{uuid.New().String()},
		})
		if rrSendBadAtt.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 unavailable attachment on send, got %d (%s)", rrSendBadAtt.Code, rrSendBadAtt.Body.String())
		}

		// Blocked user check on edit
		if _, err := database.ExecContext(ctx, `INSERT INTO blocked_users (blocker_id, blocked_id) VALUES ($1, $2)`, bobID, aliceID); err != nil {
			t.Fatalf("insert blocked user: %v", err)
		}
		defer func() {
			_, _ = database.ExecContext(ctx, `DELETE FROM blocked_users WHERE blocker_id = $1 AND blocked_id = $2`, bobID, aliceID)
		}()
		rrBlocked := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+conv.ID.String()+"/messages/"+normalMsg.ID.String(), aliceID, validEditBody)
		if rrBlocked.Code != http.StatusForbidden {
			t.Fatalf("expected 403 blocked user on edit, got %d (%s)", rrBlocked.Code, rrBlocked.Body.String())
		}
		assertNoInternalErrorLeak(t, rrBlocked.Body.String())

		// Valid ordinary edit works after unblock
		if _, err := database.ExecContext(ctx, `DELETE FROM blocked_users WHERE blocker_id = $1 AND blocked_id = $2`, bobID, aliceID); err != nil {
			t.Fatalf("cleanup blocked user: %v", err)
		}
		rrOK := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+conv.ID.String()+"/messages/"+normalMsg.ID.String(), aliceID, validEditBody)
		if rrOK.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for valid ordinary edit, got %d (%s)", rrOK.Code, rrOK.Body.String())
		}
	})
}

func TestPriority3And4_UpdateGroupMetadataTxAuthAndSendErrAttachmentUnavailable(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "")
	filesSvc := files.NewService(database, store, folderMgr, 25*1024*1024)
	hub := messaging.NewHub()
	defer hub.Close()
	msgSvc := messaging.NewService(database, hub)

	nano := time.Now().UnixNano()
	ownerID := uuid.New()
	adminID := uuid.New()
	memberID := uuid.New()
	for i, uid := range []uuid.UUID{ownerID, adminID, memberID} {
		uname := fmt.Sprintf("p34_%d_%d", nano, i)
		if _, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', 'User', TRUE)
		`, uid, uname, uname+"@veza.test"); err != nil {
			t.Fatalf("insert user %d: %v", i, err)
		}
	}

	group, err := msgSvc.CreateGroupConversation(ctx, ownerID, "Initial Group Title", []uuid.UUID{adminID, memberID})
	if err != nil {
		t.Fatalf("CreateGroupConversation: %v", err)
	}
	if err := msgSvc.UpdateParticipantRole(ctx, group.ID, ownerID, adminID, "admin"); err != nil {
		t.Fatalf("promote admin: %v", err)
	}

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R'}
	adminAvatar, err := uploadTestFile(ctx, filesSvc, adminID, nil, "admin-avatar.png", pngBytes, false, gdrive.CategoryAttachments)
	if err != nil {
		t.Fatalf("upload adminAvatar: %v", err)
	}
	ownerAvatar, err := uploadTestFile(ctx, filesSvc, ownerID, nil, "owner-avatar.png", pngBytes, false, gdrive.CategoryAttachments)
	if err != nil {
		t.Fatalf("upload ownerAvatar: %v", err)
	}

	r := chi.NewRouter()
	r.Patch("/api/v1/conversations/{convID}/group", handleUpdateGroupMetadata(msgSvc))
	r.Post("/api/v1/conversations/{convID}/messages", handleSendMessage(msgSvc))

	doJSONReq := func(method, path string, userID uuid.UUID, body any) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req = req.WithContext(middleware.ContextWithUser(req.Context(), &auth.User{ID: userID}))
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		return rr
	}

	t.Run("UpdateGroupMetadataRejectsConcurrentlyDemotedAndRemovedAdminUnderLock", func(t *testing.T) {
		txLock, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin txLock: %v", err)
		}
		var lockedID uuid.UUID
		if err := txLock.QueryRowContext(ctx, `SELECT id FROM conversations WHERE id = $1 FOR UPDATE`, group.ID).Scan(&lockedID); err != nil {
			_ = txLock.Rollback()
			t.Fatalf("lock group conversation: %v", err)
		}

		raceTitle := "Hijacked Group Title"
		errCh := make(chan error, 1)
		go func() {
			_, uErr := msgSvc.UpdateGroupMetadata(ctx, group.ID, adminID, &raceTitle, nil, &adminAvatar.ID, nil)
			errCh <- uErr
		}()

		time.Sleep(100 * time.Millisecond)
		select {
		case early := <-errCh:
			_ = txLock.Rollback()
			t.Fatalf("UpdateGroupMetadata should block on conversations FOR UPDATE before committing auth, returned early: %v", early)
		default:
		}

		// Demote admin -> member while holding conversation lock.
		if _, err := txLock.ExecContext(ctx, `UPDATE conversation_participants SET role = 'member' WHERE conversation_id = $1 AND user_id = $2`, group.ID, adminID); err != nil {
			_ = txLock.Rollback()
			t.Fatalf("demote admin inside lock tx: %v", err)
		}
		if err := txLock.Commit(); err != nil {
			t.Fatalf("commit txLock: %v", err)
		}

		if err := <-errCh; !errors.Is(err, messaging.ErrUnauthorizedAction) {
			t.Fatalf("expected ErrUnauthorizedAction after concurrent demotion, got: %v", err)
		}

		var dbTitle string
		var dbAvatar *uuid.UUID
		_ = database.QueryRowContext(ctx, `SELECT title, avatar_file_id FROM conversations WHERE id = $1`, group.ID).Scan(&dbTitle, &dbAvatar)
		if dbTitle != "Initial Group Title" || dbAvatar != nil {
			t.Fatalf("group metadata mutated despite demotion race: title=%q avatar=%v", dbTitle, dbAvatar)
		}

		// Re-promote admin, then concurrently remove them under lock before UpdateGroupMetadata runs.
		if err := msgSvc.UpdateParticipantRole(ctx, group.ID, ownerID, adminID, "admin"); err != nil {
			t.Fatalf("re-promote admin: %v", err)
		}
		txLock2, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin txLock2: %v", err)
		}
		if err := txLock2.QueryRowContext(ctx, `SELECT id FROM conversations WHERE id = $1 FOR UPDATE`, group.ID).Scan(&lockedID); err != nil {
			_ = txLock2.Rollback()
			t.Fatalf("lock group conversation 2: %v", err)
		}
		errCh2 := make(chan error, 1)
		go func() {
			_, uErr := msgSvc.UpdateGroupMetadata(ctx, group.ID, adminID, &raceTitle, nil, &adminAvatar.ID, nil)
			errCh2 <- uErr
		}()
		time.Sleep(100 * time.Millisecond)
		if _, err := txLock2.ExecContext(ctx, `DELETE FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, group.ID, adminID); err != nil {
			_ = txLock2.Rollback()
			t.Fatalf("remove admin inside lock tx: %v", err)
		}
		if err := txLock2.Commit(); err != nil {
			t.Fatalf("commit txLock2: %v", err)
		}
		if err := <-errCh2; !errors.Is(err, messaging.ErrUnauthorizedAction) {
			t.Fatalf("expected ErrUnauthorizedAction after concurrent removal, got: %v", err)
		}

		// Even no-op metadata calls enforce auth and group checks inside tx.
		if _, err := msgSvc.UpdateGroupMetadata(ctx, group.ID, memberID, nil, nil, nil, nil); !errors.Is(err, messaging.ErrUnauthorizedAction) {
			t.Fatalf("expected ErrUnauthorizedAction for member empty update, got: %v", err)
		}
		dm, err := msgSvc.GetOrCreateConversation(ctx, ownerID, memberID)
		if err != nil {
			t.Fatalf("GetOrCreateConversation: %v", err)
		}
		rrDM := doJSONReq(http.MethodPatch, "/api/v1/conversations/"+dm.ID.String()+"/group", ownerID, map[string]any{"title": "Invalid DM"})
		if rrDM.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request for non-group UpdateGroupMetadata, got %d (%s)", rrDM.Code, rrDM.Body.String())
		}

		// Owner update with valid avatar still succeeds cleanly.
		okTitle := "Verified Updated Group"
		updated, err := msgSvc.UpdateGroupMetadata(ctx, group.ID, ownerID, &okTitle, nil, &ownerAvatar.ID, nil)
		if err != nil {
			t.Fatalf("valid owner UpdateGroupMetadata failed: %v", err)
		}
		if updated.Title != okTitle || updated.AvatarFileID == nil || *updated.AvatarFileID != ownerAvatar.ID {
			t.Fatalf("unexpected updated group metadata: title=%q avatar=%v", updated.Title, updated.AvatarFileID)
		}
	})

	t.Run("SendMessageReturnsUnwrappedErrAttachmentUnavailableAndHTTP400", func(t *testing.T) {
		cipher := base64.StdEncoding.EncodeToString([]byte("msg-payload"))
		ephem := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
		nonce := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 24))

		deletedFile, err := uploadTestFile(ctx, filesSvc, ownerID, nil, "pending-delete.png", pngBytes, false, gdrive.CategoryAttachments)
		if err != nil {
			t.Fatalf("upload deletedFile: %v", err)
		}
		if _, err := database.ExecContext(ctx, `UPDATE files SET status = 'deleted' WHERE id = $1`, deletedFile.ID); err != nil {
			t.Fatalf("mark file deleted: %v", err)
		}

		for _, tc := range []struct {
			name string
			id   uuid.UUID
		}{
			{name: "NonexistentAttachment", id: uuid.New()},
			{name: "DeletedAttachment", id: deletedFile.ID},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, sendErr := msgSvc.SendMessage(ctx, ownerID, group.ID, messaging.SendMessageInput{
					IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
					AttachmentFileIDs: []uuid.UUID{tc.id},
				})
				if !errors.Is(sendErr, messaging.ErrAttachmentUnavailable) {
					t.Fatalf("expected ErrAttachmentUnavailable, got: %v", sendErr)
				}
				if sendErr.Error() != messaging.ErrAttachmentUnavailable.Error() {
					t.Fatalf("expected unwrapped error message %q (no 'commit:' prefix), got: %q", messaging.ErrAttachmentUnavailable.Error(), sendErr.Error())
				}

				rr := doJSONReq(http.MethodPost, "/api/v1/conversations/"+group.ID.String()+"/messages", ownerID, map[string]any{
					"is_encrypted": true, "ciphertext": cipher, "ephemeral_key": ephem, "nonce": nonce,
					"attachment_file_ids": []string{tc.id.String()},
				})
				if rr.Code != http.StatusBadRequest {
					t.Fatalf("expected 400 Bad Request for unavailable attachment, got %d (%s)", rr.Code, rr.Body.String())
				}
				if !strings.Contains(rr.Body.String(), messaging.ErrAttachmentUnavailable.Error()) {
					t.Fatalf("expected HTTP body to include %q, got %s", messaging.ErrAttachmentUnavailable.Error(), rr.Body.String())
				}
			})
		}
	})
}
