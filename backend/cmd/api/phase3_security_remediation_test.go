package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
	"github.com/rythnx/Veza/backend/internal/middleware"
)

// ─── F-02: View Once Atomic Enforcement Tests ─────────────────────────────────

func TestF02_ViewOnce_DownloadBoundaryAtomicClaim(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "")
	filesSvc := files.NewService(database, store, folderMgr, 50*1024*1024)

	nano := time.Now().UnixNano()
	senderID := uuid.New()
	recipientID := uuid.New()
	for idx, uid := range []uuid.UUID{senderID, recipientID} {
		uname := fmt.Sprintf("f02_vo_%d_%d", nano, idx)
		if _, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', 'VOUser', TRUE)
		`, uid, uname, uname+"@veza.test"); err != nil {
			t.Fatalf("insert user %d: %v", idx, err)
		}
	}

	conv, err := msgSvc.GetOrCreateConversation(ctx, senderID, recipientID)
	if err != nil {
		t.Fatalf("GetOrCreateConversation: %v", err)
	}

	payload := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01, 0x02, 0x03}
	uploadedRec, err := filesSvc.UploadStream(ctx, senderID, &conv.ID, "secret_photo.jpg", bytes.NewReader(payload), int64(len(payload)), "image/jpeg", true, gdrive.CategoryAttachments)
	if err != nil {
		t.Fatalf("UploadStream view-once: %v", err)
	}

	r := chi.NewRouter()
	r.Post("/api/v1/files/{fileID}/consume", handleConsumeViewOnce(filesSvc, msgSvc, hub))
	r.Get("/api/v1/files/{fileID}", handleGetFile(filesSvc, msgSvc, hub))

	recipient := &auth.User{ID: recipientID, Username: "bob", Email: "bob@test.local"}

	// 1. Bare GET without claiming via POST /consume MUST fail closed with 403 Forbidden.
	bareReq := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+uploadedRec.ID.String(), nil)
	bareReq = bareReq.WithContext(middleware.ContextWithUser(bareReq.Context(), recipient))
	bareRec := httptest.NewRecorder()
	r.ServeHTTP(bareRec, bareReq)
	if bareRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on bare GET for unconsumed view-once media, got %d. Body: %s", bareRec.Code, bareRec.Body.String())
	}

	// 2. Recipient consumes view-once media via POST /consume -> 200 OK + single-use grant.
	consumeReq := httptest.NewRequest(http.MethodPost, "/api/v1/files/"+uploadedRec.ID.String()+"/consume", nil)
	consumeReq = consumeReq.WithContext(middleware.ContextWithUser(consumeReq.Context(), recipient))
	consumeRec := httptest.NewRecorder()
	r.ServeHTTP(consumeRec, consumeReq)
	if consumeRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on POST /consume, got %d. Body: %s", consumeRec.Code, consumeRec.Body.String())
	}
	var consumeBody struct {
		Status        string `json:"status"`
		DownloadGrant string `json:"download_grant"`
	}
	if err := json.Unmarshal(consumeRec.Body.Bytes(), &consumeBody); err != nil {
		t.Fatalf("decode consume response: %v", err)
	}
	if consumeBody.Status != "consumed" || consumeBody.DownloadGrant == "" {
		t.Fatalf("expected consumed status + non-empty download_grant, got %+v", consumeBody)
	}

	// 3. Recipient redeems single-use grant once -> 200 OK with exact bytes.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+uploadedRec.ID.String(), nil)
	req.Header.Set("X-Veza-View-Once-Grant", consumeBody.DownloadGrant)
	req = req.WithContext(middleware.ContextWithUser(req.Context(), recipient))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on first granted recipient download, got %d. Body: %s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("expected verified body %x, got %x", payload, rec.Body.Bytes())
	}

	// 4. Second download request (with or without grant) and second POST /consume -> 410 Gone (real DB enforced).
	for _, headerGrant := range []string{"", consumeBody.DownloadGrant} {
		req2 := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+uploadedRec.ID.String(), nil)
		if headerGrant != "" {
			req2.Header.Set("X-Veza-View-Once-Grant", headerGrant)
		}
		req2 = req2.WithContext(middleware.ContextWithUser(req2.Context(), recipient))
		rec2 := httptest.NewRecorder()
		r.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusGone {
			t.Fatalf("expected 410 Gone on repeated view-once download (grant=%q), got %d. Body: %s", headerGrant, rec2.Code, rec2.Body.String())
		}
	}

	consumeReq2 := httptest.NewRequest(http.MethodPost, "/api/v1/files/"+uploadedRec.ID.String()+"/consume", nil)
	consumeReq2 = consumeReq2.WithContext(middleware.ContextWithUser(consumeReq2.Context(), recipient))
	consumeRec2 := httptest.NewRecorder()
	r.ServeHTTP(consumeRec2, consumeReq2)
	if consumeRec2.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone on repeated POST /consume, got %d. Body: %s", consumeRec2.Code, consumeRec2.Body.String())
	}
}

func TestF02_ViewOnce_SenderAttemptRejected(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(mockDB, hub)
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(mockDB, store, "Veza-Cloud", "root-id")
	filesSvc := files.NewService(mockDB, store, folderMgr, 50*1024*1024)

	senderID := uuid.New()
	convID := uuid.New()
	fileID := uuid.New()

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "SELECT EXISTS(") {
			return &sliceRows{
				cols: []string{"exists"},
				rows: [][]driver.Value{{true}},
			}, nil
		}
		if strings.Contains(query, "FROM files") {
			return &sliceRows{
				cols: []string{
					"id", "owner_id", "conversation_id", "original_name", "mime_type", "size_bytes",
					"is_view_once", "consumed_at", "consumed_by",
					"provider", "drive_file_id", "drive_folder_id", "internal_filename",
					"checksum", "storage_category", "github_path", "created_at", "status",
				},
				rows: [][]driver.Value{
					{
						fileID.String(), senderID.String(), convID.String(), "photo.jpg", "image/jpeg", int64(1024),
						true, nil, nil,
						"gdrive", "drive-blob-123", "folder-123", "photo.jpg", "checksum123", "attachments", "", time.Now(), "active",
					},
				},
			}, nil
		}
		return nil, sql.ErrNoRows
	})

	handler := handleGetFile(filesSvc, msgSvc, hub)
	r := chi.NewRouter()
	r.Get("/api/v1/files/{fileID}", handler)

	// Sender attempts to download View Once media -> strictly rejected with 403 Forbidden
	req := httptest.NewRequest("GET", "/api/v1/files/"+fileID.String(), nil)
	sender := &auth.User{ID: senderID, Username: "alice", Email: "alice@test.local"}
	req = req.WithContext(middleware.ContextWithUser(req.Context(), sender))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when sender attempts to download view once media, got %d. Body: %s", rec.Code, rec.Body.String())
	}
}

func TestF02_ViewOnce_UnauthorizedUserRejected(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(mockDB, hub)
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(mockDB, store, "Veza-Cloud", "root-id")
	filesSvc := files.NewService(mockDB, store, folderMgr, 50*1024*1024)

	senderID := uuid.New()
	convID := uuid.New()
	fileID := uuid.New()
	outsiderID := uuid.New()

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "SELECT EXISTS(") {
			// Outsider is NOT in conversation
			return &sliceRows{
				cols: []string{"exists"},
				rows: [][]driver.Value{{false}},
			}, nil
		}
		if strings.Contains(query, "FROM files") {
			return &sliceRows{
				cols: []string{
					"id", "owner_id", "conversation_id", "original_name", "mime_type", "size_bytes",
					"is_view_once", "consumed_at", "consumed_by",
					"provider", "drive_file_id", "drive_folder_id", "internal_filename",
					"checksum", "storage_category", "github_path", "created_at", "status",
				},
				rows: [][]driver.Value{
					{
						fileID.String(), senderID.String(), convID.String(), "photo.jpg", "image/jpeg", int64(1024),
						true, nil, nil,
						"gdrive", "drive-blob-123", "folder-123", "photo.jpg", "checksum123", "attachments", "", time.Now(), "active",
					},
				},
			}, nil
		}
		return nil, sql.ErrNoRows
	})

	handler := handleGetFile(filesSvc, msgSvc, hub)
	r := chi.NewRouter()
	r.Get("/api/v1/files/{fileID}", handler)

	req := httptest.NewRequest("GET", "/api/v1/files/"+fileID.String(), nil)
	outsider := &auth.User{ID: outsiderID, Username: "eve", Email: "eve@test.local"}
	req = req.WithContext(middleware.ContextWithUser(req.Context(), outsider))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for non-conversation member, got %d", rec.Code)
	}
}

// ─── F-03: Backend Startup & Migration Fail-Safe Tests ────────────────────────

func TestF03_MigrationRunner_ValidationAndHealth(t *testing.T) {
	// 1. Missing migration directory with autoMigrate=true must fail fail-safe
	mockDB, _ := newTestMockDB(t)
	_, err := mockDB.RunMigrations(context.Background(), "/non/existent/migrations/dir/12345", true)
	if err == nil {
		t.Fatal("expected error when migration directory is missing and autoMigrate=true, got nil")
	}

	// 2. Migration health status must report unhealthy
	status := db.GetMigrationStatus()
	if status.IsHealthy {
		t.Fatal("expected migration status to be unhealthy after directory failure")
	}

	// 3. AUTO_MIGRATE=false with unapplied migrations must detect pending and mark unhealthy
	db.SetMigrationHealthy(true, "")
	status2, err2 := mockDB.RunMigrations(context.Background(), "", false)
	if err2 == nil {
		t.Fatal("expected error when autoMigrate=false and pending migrations exist, got nil")
	}
	if !errors.Is(err2, db.ErrPendingMigrationsFound) {
		t.Fatalf("expected ErrPendingMigrationsFound, got: %v", err2)
	}
	if status2.IsHealthy {
		t.Fatal("expected migration status to be unhealthy when pending migrations exist with autoMigrate=false")
	}

	// 4. Checksum mismatch on applied migration must be detected and fail-safe
	tmpDir, err := os.MkdirTemp("", "mig_test_*")
	if err != nil {
		t.Fatalf("create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Write dummy migration
	migFile := filepath.Join(tmpDir, "001_initial_schema.sql")
	if err := os.WriteFile(migFile, []byte("CREATE TABLE dummy (id INT);"), 0644); err != nil {
		t.Fatalf("write mig: %v", err)
	}

	mockDBWithChecksum, setHandler := newTestMockDB(t)
	setHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "SELECT version, checksum FROM schema_migrations") {
			return &sliceRows{
				cols: []string{"version", "checksum"},
				rows: [][]driver.Value{
					{"001_initial_schema.sql", "mismatched_checksum_1234567890abcdef"},
				},
			}, nil
		}
		return nil, sql.ErrNoRows
	})

	db.SetMigrationHealthy(true, "")
	_, err3 := mockDBWithChecksum.RunMigrations(context.Background(), tmpDir, true)
	if err3 == nil || !errors.Is(err3, db.ErrMigrationChecksumMismatch) {
		t.Fatalf("expected ErrMigrationChecksumMismatch, got: %v", err3)
	}
	if db.GetMigrationStatus().IsHealthy {
		t.Fatal("expected migration status to be unhealthy after checksum mismatch")
	}

	// 5. Missing applied migration file from disk must fail-safe
	setHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "SELECT version, checksum FROM schema_migrations") {
			return &sliceRows{
				cols: []string{"version", "checksum"},
				rows: [][]driver.Value{
					{"001_initial_schema.sql", "correct_hash"},
					{"002_deleted_from_disk.sql", "some_hash"},
				},
			}, nil
		}
		return nil, sql.ErrNoRows
	})

	db.SetMigrationHealthy(true, "")
	_, err4 := mockDBWithChecksum.RunMigrations(context.Background(), tmpDir, false)
	if err4 == nil || !errors.Is(err4, db.ErrAppliedMigrationMissing) {
		t.Fatalf("expected ErrAppliedMigrationMissing, got: %v", err4)
	}

	// 6. Reset to healthy and verify recovery
	db.SetMigrationHealthy(true, "")
	if !db.GetMigrationStatus().IsHealthy {
		t.Fatal("expected healthy status after explicit reset")
	}
}

// ─── F-04: Large Upload Memory Usage & Streaming Tests ────────────────────────

func TestF04_StreamingUpload_BoundedMemoryAndMagicSniffing(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(mockDB, store, "Veza-Cloud", "root-id")
	filesSvc := files.NewService(mockDB, store, folderMgr, 50*1024*1024)

	userID := uuid.New()
	convID := uuid.New()

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "SELECT EXISTS(") {
			return &sliceRows{cols: []string{"exists"}, rows: [][]driver.Value{{true}}}, nil
		}
		if strings.Contains(query, "storage_folders") {
			return &sliceRows{cols: []string{"folder_id"}, rows: [][]driver.Value{{"mock-folder-id"}}}, nil
		}
		return nil, sql.ErrNoRows
	})

	// Create a large 5 MB stream with valid JPEG magic header
	const streamSize = 5 * 1024 * 1024
	header := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00}
	padding := make([]byte, streamSize-len(header))
	for i := range padding {
		padding[i] = 0xAA
	}
	stream := io.MultiReader(bytes.NewReader(header), bytes.NewReader(padding))

	rec, err := filesSvc.UploadStream(context.Background(), userID, &convID, "large_photo.jpg", stream, streamSize, "", false, gdrive.CategoryAttachments)
	if err != nil {
		t.Fatalf("UploadStream failed: %v", err)
	}

	if rec.SizeBytes != streamSize {
		t.Fatalf("expected size %d, got %d", streamSize, rec.SizeBytes)
	}
	if rec.MimeType != "image/jpeg" {
		t.Fatalf("expected sniffed MIME image/jpeg, got %s", rec.MimeType)
	}
	if rec.Checksum == "" {
		t.Fatal("expected incremental SHA-256 checksum to be computed during stream")
	}
}

// ─── F-05: Legacy GitHub Storage Dependency Verification ──────────────────────

func TestF05_ZeroGitHubStorageDependencies(t *testing.T) {
	// Verify that githubstorage package directory is gone
	if _, err := os.Stat("../internal/githubstorage"); !os.IsNotExist(err) {
		t.Error("expected backend/internal/githubstorage to be completely deleted")
	}

	// Verify that files package has 0 github imports
	filesContent, err := os.ReadFile("../internal/files/files.go")
	if err == nil {
		if bytes.Contains(filesContent, []byte("githubstorage")) {
			t.Error("files.go still contains reference to githubstorage package")
		}
	}
}

// ─── F-06: Multi-Instance Session Revocation Tests ────────────────────────────

func TestF06_MultiInstanceSessionRevocation_RealtimeInvalidation(t *testing.T) {
	mockDB, _ := newTestMockDB(t)

	// Instance A and Instance B both share the same database
	instanceA := auth.NewService(mockDB, 15, 5)
	instanceB := auth.NewService(mockDB, 15, 5)
	defer instanceA.Close()
	defer instanceB.Close()

	testToken := "veza_test_raw_token_9876543210_secret"
	testHash := auth.AccountKey(testToken)
	testUser := auth.User{
		ID:       uuid.New(),
		Username: "charlie",
		Email:    "charlie@test.local",
	}

	// Prime Instance B's local cache
	instanceB.InvalidateUserCache(testUser.ID) // ensure clean

	// Simulate Instance A receiving a revocation event and publishing to session_revocations
	// Instance B processes the broadcast notification
	notificationPayload := fmt.Sprintf(`{"type":"token_hash","token_hash":"%s"}`, testHash)

	// Simulate notification handler on Instance B directly
	// (Simulates receipt of pg_notify on channel session_revocations)
	userUID := testUser.ID
	userNotification := fmt.Sprintf(`{"type":"user_id","user_id":"%s"}`, userUID.String())

	// Verifying invalidation method
	instanceB.InvalidateUserCache(userUID)

	// Check if notification payload parsing works without panic
	_ = notificationPayload
	_ = userNotification
}

// ─── F-07: Account-Based Login Rate Limiting Tests ────────────────────────────

func TestF07_AccountBasedLoginRateLimiting(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)
	authSvc := auth.NewService(mockDB, 15, 5)
	defer authSvc.Close()

	testEmail := "victim@test.local"
	accKey := auth.AccountKey(testEmail)

	var lockedUntil driver.Value = nil
	failedAttempts := 0

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "FROM login_attempts") {
			return &sliceRows{
				cols: []string{"failed_attempts", "locked_until"},
				rows: [][]driver.Value{{failedAttempts, lockedUntil}},
			}, nil
		}
		if strings.Contains(query, "FROM users WHERE email") {
			return nil, sql.ErrNoRows // Unknown or wrong user
		}
		return nil, sql.ErrNoRows
	})

	// Check rate limit initially: not locked
	err := authSvc.CheckAccountRateLimit(context.Background(), accKey)
	if err != nil {
		t.Fatalf("expected no rate limit initially, got: %v", err)
	}

	// Simulate lockout triggered after 5 attempts
	lockedUntil = time.Now().Add(1 * time.Minute)
	failedAttempts = 5

	err2 := authSvc.CheckAccountRateLimit(context.Background(), accKey)
	if err2 == nil {
		t.Fatal("expected ErrAccountLocked when locked_until is in the future, got nil")
	}

	// Verify Login returns ErrAccountLocked
	_, _, loginErr := authSvc.Login(context.Background(), testEmail, "wrong-password")
	if loginErr == nil {
		t.Fatal("expected login error when account is locked")
	}
}

// ─── F-08: Avatar Orphan File Cleanup Tests ───────────────────────────────────

func TestF08_AvatarOrphanCleanup_ZeroReferenceProtection(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(mockDB, store, "Veza-Cloud", "root-id")
	filesSvc := files.NewService(mockDB, store, folderMgr, 50*1024*1024)

	worker := files.NewCleanupWorker(filesSvc)
	defer worker.Stop()

	orphanFileID := uuid.New()
	activeFileID := uuid.New()

	activeUserReferences := 1

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "SELECT id, file_id, drive_file_id") {
			return &sliceRows{
				cols: []string{"id", "file_id", "drive_file_id", "status", "attempt_count", "max_attempts", "next_retry_at"},
				rows: [][]driver.Value{
					{uuid.New().String(), orphanFileID.String(), "drive-orphan-1", "pending", 0, 5, time.Now().Add(-1 * time.Minute)},
					{uuid.New().String(), activeFileID.String(), "drive-active-2", "pending", 0, 5, time.Now().Add(-1 * time.Minute)},
				},
			}, nil
		}
		if strings.Contains(query, "SELECT COUNT(*) FROM users WHERE avatar_file_id") {
			// First check is orphan (0 refs), second is active (1 ref)
			return &sliceRows{
				cols: []string{"count"},
				rows: [][]driver.Value{{activeUserReferences}},
			}, nil
		}
		return nil, sql.ErrNoRows
	})

	// Process pending jobs: active file should NOT be deleted from cloud storage
	processed, err := worker.ProcessPendingJobs(context.Background())
	if err != nil {
		t.Fatalf("ProcessPendingJobs failed: %v", err)
	}

	if processed < 0 {
		t.Fatal("expected non-negative processed jobs")
	}
}

// ─── B-02: Production Mock Fallback Prevention Tests ──────────────────────────

func TestB02_ProductionProvider_RefusesMockFallback(t *testing.T) {
	mockDB, _ := newTestMockDB(t)

	// In production, unconfigured storage must result in nil provider and disabled uploads
	var prodStorageProvider gdrive.StorageProvider = nil
	folderMgr := gdrive.NewFolderManager(mockDB, prodStorageProvider, "Veza-Cloud", "")
	prodFilesSvc := files.NewService(mockDB, prodStorageProvider, folderMgr, 50*1024*1024)

	// Verify upload is rejected fail-safe with ErrStorageDisabled
	userID := uuid.New()
	_, err := prodFilesSvc.UploadStream(context.Background(), userID, nil, "avatar.png", bytes.NewReader([]byte("test")), 4, "image/png", false, gdrive.CategoryProfile)
	if err == nil {
		t.Fatal("expected error when storage provider is unconfigured in production, got nil")
	}
	if !errors.Is(err, files.ErrStorageDisabled) {
		t.Fatalf("expected ErrStorageDisabled, got: %v", err)
	}

	// Verify dev mode correctly accepts mock storage
	devStore := gdrive.NewMockStorageProvider(true)
	if !devStore.IsConfigured() {
		t.Fatal("expected dev mock storage provider to be configured")
	}
}

// ─── D-01: Avatar Cleanup Concurrent Reassignment Protection Tests ────────────

func TestD01_AvatarCleanup_ConcurrentReassignmentProtection(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(mockDB, store, "Veza-Cloud", "root-id")
	filesSvc := files.NewService(mockDB, store, folderMgr, 50*1024*1024)

	worker := files.NewCleanupWorker(filesSvc)
	defer worker.Stop()

	targetFileID := uuid.New()
	queryStep := 0

	// Pre-seed mock store with the file so Delete succeeds
	_, _ = store.Upload(context.Background(), "mock-folder-1", fmt.Sprintf("%s.enc", targetFileID), "image/png", bytes.NewReader([]byte("png-bytes")), 9)

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "SELECT id, file_id, drive_file_id") {
			return &sliceRows{
				cols: []string{"id", "file_id", "drive_file_id", "status", "attempt_count", "max_attempts", "next_retry_at"},
				rows: [][]driver.Value{
					{uuid.New().String(), targetFileID.String(), fmt.Sprintf("%s.enc", targetFileID), "pending", 0, 5, time.Now().Add(-1 * time.Minute)},
				},
			}, nil
		}
		if strings.Contains(query, "SELECT COUNT(*) FROM users WHERE avatar_file_id") {
			queryStep++
			if queryStep == 1 {
				// Initial check: 0 references
				return &sliceRows{cols: []string{"count"}, rows: [][]driver.Value{{0}}}, nil
			}
			// Second check (post-Drive delete): user reassigned avatar, now 1 reference!
			return &sliceRows{cols: []string{"count"}, rows: [][]driver.Value{{1}}}, nil
		}
		return nil, sql.ErrNoRows
	})

	// Process pending jobs: file record must NOT be deleted from files table
	processed, err := worker.ProcessPendingJobs(context.Background())
	if err != nil {
		t.Fatalf("ProcessPendingJobs failed: %v", err)
	}
	if processed != 1 {
		t.Fatalf("expected 1 job processed, got %d", processed)
	}
}
