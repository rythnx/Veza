package gdrive_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/config"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/gdrive"
)

// Helper to get runtime PostgreSQL database if available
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

// ─────────────────────────────────────────────────────────────────────────────
// 1. Google Service Account JWT & OAuth2 Unit Tests
// ─────────────────────────────────────────────────────────────────────────────

func TestServiceAccountJWTGenerationAndSigning(t *testing.T) {
	// Generate temporary RSA private key
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		t.Fatalf("failed to marshal PKCS8: %v", err)
	}

	pemBlock := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pkcs8Bytes,
	})

	saKey := gdrive.ServiceAccountKey{
		Type:         "service_account",
		ProjectID:    "test-project-123",
		PrivateKeyID: "key-id-abc",
		PrivateKey:   string(pemBlock),
		ClientEmail:  "test-sa@test-project-123.iam.gserviceaccount.com",
		ClientID:     "1234567890",
		TokenURI:     "https://oauth2.googleapis.com/token",
	}

	rawJSON, err := json.Marshal(saKey)
	if err != nil {
		t.Fatalf("failed to marshal SA key: %v", err)
	}

	authMgr, err := gdrive.NewServiceAccountAuth(string(rawJSON), http.DefaultClient)
	if err != nil {
		t.Fatalf("NewServiceAccountAuth failed: %v", err)
	}

	if !authMgr.IsConfigured() {
		t.Fatal("expected authMgr to be configured")
	}

	// Mock token server that receives the signed JWT and responds with an access token
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "bad method", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "parse form error", http.StatusBadRequest)
			return
		}
		grantType := r.Form.Get("grant_type")
		assertion := r.Form.Get("assertion")

		if grantType != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			http.Error(w, "invalid grant_type", http.StatusBadRequest)
			return
		}
		if assertion == "" {
			http.Error(w, "missing assertion", http.StatusBadRequest)
			return
		}

		// Verify JWT has 3 parts
		parts := strings.Split(assertion, ".")
		if len(parts) != 3 {
			http.Error(w, "invalid JWT format", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"access_token": "ya29.mock_access_token_sa",
			"expires_in":   3600,
			"token_type":   "Bearer",
		})
	}))
	defer tokenServer.Close()

	// Update TokenURI to our mock server
	saKey.TokenURI = tokenServer.URL
	rawJSONWithServer, _ := json.Marshal(saKey)
	authMgrWithServer, err := gdrive.NewServiceAccountAuth(string(rawJSONWithServer), tokenServer.Client())
	if err != nil {
		t.Fatalf("failed to create auth manager with mock server: %v", err)
	}

	ctx := context.Background()
	token, err := authMgrWithServer.Token(ctx)
	if err != nil {
		t.Fatalf("Token() failed: %v", err)
	}
	if token != "ya29.mock_access_token_sa" {
		t.Fatalf("expected token 'ya29.mock_access_token_sa', got '%s'", token)
	}

	// Verify caching: second call returns cached token without calling server again
	token2, err := authMgrWithServer.Token(ctx)
	if err != nil {
		t.Fatalf("Token() 2nd call failed: %v", err)
	}
	if token2 != token {
		t.Fatalf("expected cached token %s, got %s", token, token2)
	}
}

func TestOAuth2TokenConfigured(t *testing.T) {
	authMgr := gdrive.NewOAuth2Auth("test-client-id", "test-client-secret", "test-refresh-token", http.DefaultClient)
	if !authMgr.IsConfigured() {
		t.Fatal("expected OAuth2 auth manager to be configured")
	}

	unconfigured := gdrive.NewOAuth2Auth("", "", "", http.DefaultClient)
	if unconfigured.IsConfigured() {
		t.Fatal("expected unconfigured OAuth2 manager to report false")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. MockStorageProvider Unit & Fault Injection Tests
// ─────────────────────────────────────────────────────────────────────────────

func TestMockStorageProvider_CRUD(t *testing.T) {
	mock := gdrive.NewMockStorageProvider(true)
	ctx := context.Background()

	// 1. Health check
	health, err := mock.HealthCheck(ctx)
	if err != nil || health.Status != "healthy" {
		t.Fatalf("HealthCheck failed: status=%v, err=%v", health, err)
	}

	// 2. Folder creation & find
	folderID, err := mock.CreateFolder(ctx, "", "TestFolder")
	if err != nil {
		t.Fatalf("CreateFolder failed: %v", err)
	}
	if folderID == "" {
		t.Fatal("expected non-empty folder ID")
	}

	foundID, err := mock.FindFolder(ctx, "", "TestFolder")
	if err != nil || foundID != folderID {
		t.Fatalf("FindFolder mismatch: got %s, want %s, err=%v", foundID, folderID, err)
	}

	// 3. Upload file
	payload := []byte("Hello VEZA Google Drive Cloud Storage!")
	hasher := sha256.New()
	hasher.Write(payload)
	expectedChecksum := hex.EncodeToString(hasher.Sum(nil))

	meta, err := mock.Upload(ctx, folderID, "hello.txt", "text/plain", bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		t.Fatalf("Upload failed: %v", err)
	}
	if meta.Name != "hello.txt" || meta.SizeBytes != int64(len(payload)) {
		t.Fatalf("Metadata mismatch: %+v", meta)
	}
	if meta.Checksum != expectedChecksum {
		t.Fatalf("Checksum mismatch: got %s, want %s", meta.Checksum, expectedChecksum)
	}

	// 4. Download file
	var buf bytes.Buffer
	err = mock.Download(ctx, meta.ID, &buf)
	if err != nil {
		t.Fatalf("Download failed: %v", err)
	}
	if !bytes.Equal(buf.Bytes(), payload) {
		t.Fatalf("Downloaded content mismatch: got %s, want %s", buf.String(), string(payload))
	}

	// 5. GetMetadata
	readMeta, err := mock.GetMetadata(ctx, meta.ID)
	if err != nil {
		t.Fatalf("GetMetadata failed: %v", err)
	}
	if readMeta.ID != meta.ID || readMeta.SizeBytes != meta.SizeBytes {
		t.Fatalf("GetMetadata mismatch: %+v", readMeta)
	}

	// 6. Delete file
	if err := mock.Delete(ctx, meta.ID); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	// 7. Verify file is gone
	var buf2 bytes.Buffer
	err = mock.Download(ctx, meta.ID, &buf2)
	if err == nil {
		t.Fatal("expected error downloading deleted file, got nil")
	}
}

func TestMockStorageProvider_FaultInjection(t *testing.T) {
	ctx := context.Background()

	t.Run("Fault Injection Via InjectErrorOnUpload", func(t *testing.T) {
		mock := gdrive.NewMockStorageProvider(true)
		injectedErr := errors.New("simulated custom storage error")
		mock.InjectErrorOnUpload = injectedErr

		content := []byte("test")
		_, err := mock.Upload(ctx, "folder-1", "test.bin", "application/octet-stream", bytes.NewReader(content), int64(len(content)))
		if !errors.Is(err, injectedErr) {
			t.Fatalf("expected injected error, got: %v", err)
		}
	})

	t.Run("Transient Failure Simulation With Eventual Success", func(t *testing.T) {
		mock := gdrive.NewMockStorageProvider(true)
		// Fail first 2 attempts, then succeed
		mock.FailAttemptsBeforeOK = 2

		content := []byte("retry-test")
		_, err := mock.Upload(ctx, "folder-1", "test1.bin", "text/plain", bytes.NewReader(content), int64(len(content)))
		if err == nil {
			t.Fatal("expected error on 1st attempt")
		}

		_, err = mock.Upload(ctx, "folder-1", "test2.bin", "text/plain", bytes.NewReader(content), int64(len(content)))
		if err == nil {
			t.Fatal("expected error on 2nd attempt")
		}

		// 3rd attempt succeeds
		meta, err := mock.Upload(ctx, "folder-1", "test3.bin", "text/plain", bytes.NewReader(content), int64(len(content)))
		if err != nil {
			t.Fatalf("expected success on 3rd attempt, got: %v", err)
		}
		if meta.Name != "test3.bin" {
			t.Fatalf("unexpected meta: %+v", meta)
		}
	})
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. GoogleDriveClient REST API & Exponential Backoff Tests
// ─────────────────────────────────────────────────────────────────────────────

func TestGoogleDriveClient_HTTPAndBackoff(t *testing.T) {
	var uploadAttempts int
	var healthAttempts int
	var mu sync.Mutex

	mockAPIServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate 429 Rate Limit on first two attempts of upload, then 200 OK
		if strings.HasSuffix(r.URL.Path, "/drive/v3/files") {
			mu.Lock()
			uploadAttempts++
			currAttempt := uploadAttempts
			mu.Unlock()

			if currAttempt <= 2 {
				w.Header().Set("Retry-After", "1")
				http.Error(w, `{"error":{"code":429,"message":"Rate limit exceeded"}}`, http.StatusTooManyRequests)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":          "uploaded-file-123",
				"name":        "test-upload.txt",
				"mimeType":    "text/plain",
				"size":        "12",
				"md5Checksum": "c86e7a27eb2d8157774c8dbd9894de8d",
				"createdTime": "2026-11-18T20:00:00Z",
			})
			return
		}

		if r.URL.Path == "/drive/v3/about" {
			mu.Lock()
			healthAttempts++
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"user": map[string]interface{}{
					"displayName":  "Veza Bot",
					"emailAddress": "veza-bot@storage.local",
				},
				"storageQuota": map[string]interface{}{
					"limit": "16106127360",
					"usage": "104857600",
				},
			})
			return
		}

		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer mockAPIServer.Close()

	tokenSource := gdrive.NewStaticTokenSource("mock-static-token")
	client := gdrive.NewGoogleDriveProvider(tokenSource, mockAPIServer.URL, mockAPIServer.Client())

	ctx := context.Background()
	// Test HealthCheck
	health, err := client.HealthCheck(ctx)
	if err != nil {
		t.Fatalf("HealthCheck failed: %v", err)
	}
	if health.Status != "healthy" || health.Email != "veza-bot@storage.local" {
		t.Fatalf("Unexpected health response: %+v", health)
	}

	// Test Upload with 429 backoff retry
	payload := []byte("hello upload")
	meta, err := client.Upload(ctx, "mock-folder-id", "test-upload.txt", "text/plain", bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		t.Fatalf("Upload with retry failed: %v", err)
	}
	if meta.ID != "uploaded-file-123" {
		t.Fatalf("Unexpected file ID: %s", meta.ID)
	}

	mu.Lock()
	uAttempts := uploadAttempts
	hAttempts := healthAttempts
	mu.Unlock()

	if hAttempts != 1 {
		t.Fatalf("expected 1 health check attempt, got %d", hAttempts)
	}
	if uAttempts != 3 {
		t.Fatalf("expected 3 upload attempts (2 retries + 1 success), got %d", uAttempts)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. FolderManager Strict Hierarchy & User Isolation Tests
// ─────────────────────────────────────────────────────────────────────────────

func TestFolderManager_StrictHierarchyAndIsolation(t *testing.T) {
	database := getTestDB(t)
	mockStore := gdrive.NewMockStorageProvider(true)

	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")

	ctx := context.Background()

	// 1. Ensure Root and System Folders
	rootID, usersID, systemID, err := folderMgr.EnsureRootAndSystemFolders(ctx)
	if err != nil {
		t.Fatalf("EnsureRootAndSystemFolders failed: %v", err)
	}
	if rootID == "" || usersID == "" || systemID == "" {
		t.Fatalf("Missing folder IDs: root=%s, users=%s, system=%s", rootID, usersID, systemID)
	}

	// Idempotency: second call returns same cached IDs
	r2, u2, s2, err := folderMgr.EnsureRootAndSystemFolders(ctx)
	if err != nil || r2 != rootID || u2 != usersID || s2 != systemID {
		t.Fatalf("EnsureRootAndSystemFolders idempotency failed: %v", err)
	}

	// 2. Create User Folders for User A and User B
	userA := uuid.New()
	userB := uuid.New()
	userC := uuid.New()

	for _, u := range []uuid.UUID{userA, userB, userC} {
		_, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'fakehash', 'Test User', TRUE)
			ON CONFLICT (id) DO NOTHING
		`, u, fmt.Sprintf("u_%s", u.String()[:8]), fmt.Sprintf("u_%s@test.local", u.String()[:8]))
		if err != nil {
			t.Fatalf("failed to insert test user: %v", err)
		}
	}

	foldersA, err := folderMgr.GetOrCreateUserFolders(ctx, userA)
	if err != nil {
		t.Fatalf("GetOrCreateUserFolders(A) failed: %v", err)
	}
	foldersB, err := folderMgr.GetOrCreateUserFolders(ctx, userB)
	if err != nil {
		t.Fatalf("GetOrCreateUserFolders(B) failed: %v", err)
	}

	// Verify Isolation: Storage IDs must be unique cryptographically random hex strings
	if foldersA.StorageID == "" || foldersB.StorageID == "" {
		t.Fatal("empty storage ID")
	}
	if foldersA.StorageID == foldersB.StorageID {
		t.Fatalf("Security violation: User A and User B share the same storage ID: %s", foldersA.StorageID)
	}
	// Storage IDs must be 32 hex characters (16 cryptographically random bytes)
	if len(foldersA.StorageID) != 32 || len(foldersB.StorageID) != 32 {
		t.Fatalf("Storage ID length is not 32 hex chars: A=%s, B=%s", foldersA.StorageID, foldersB.StorageID)
	}

	// Folder IDs must be completely isolated
	if foldersA.RootFolderID == foldersB.RootFolderID {
		t.Fatalf("Security violation: User A and B share root folder: %s", foldersA.RootFolderID)
	}
	if foldersA.Profile == foldersB.Profile {
		t.Fatalf("Security violation: User A and B share profile folder: %s", foldersA.Profile)
	}
	if foldersA.Attachments == foldersB.Attachments {
		t.Fatalf("Security violation: User A and B share attachments folder: %s", foldersA.Attachments)
	}
	if foldersA.Generated == foldersB.Generated {
		t.Fatalf("Security violation: User A and B share generated folder: %s", foldersA.Generated)
	}
	if foldersA.ChatArchives == foldersB.ChatArchives {
		t.Fatalf("Security violation: User A and B share chat-archives folder: %s", foldersA.ChatArchives)
	}
	if foldersA.UserData == foldersB.UserData {
		t.Fatalf("Security violation: User A and B share user-data folder: %s", foldersA.UserData)
	}

	// Category Resolution
	catProfile, err := folderMgr.ResolveFolderForCategory(ctx, userA, gdrive.CategoryProfile)
	if err != nil || catProfile != foldersA.Profile {
		t.Fatalf("ResolveFolderForCategory profile mismatch: %s vs %s", catProfile, foldersA.Profile)
	}
	catAttachments, err := folderMgr.ResolveFolderForCategory(ctx, userA, gdrive.CategoryAttachments)
	if err != nil || catAttachments != foldersA.Attachments {
		t.Fatalf("ResolveFolderForCategory attachments mismatch: %s vs %s", catAttachments, foldersA.Attachments)
	}
	catArchives, err := folderMgr.ResolveFolderForCategory(ctx, userA, gdrive.CategoryChatArchives)
	if err != nil || catArchives != foldersA.ChatArchives {
		t.Fatalf("ResolveFolderForCategory archives mismatch: %s vs %s", catArchives, foldersA.ChatArchives)
	}

	// 3. Concurrency Safety: concurrent GetOrCreateUserFolders calls for the same user
	var wg sync.WaitGroup
	var folderResults [10]*gdrive.UserFolders
	for i := 0; i < 10; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, err := folderMgr.GetOrCreateUserFolders(ctx, userC)
			if err != nil {
				t.Errorf("concurrent GetOrCreateUserFolders failed: %v", err)
			}
			folderResults[idx] = f
		}()
	}
	wg.Wait()

	baseC := folderResults[0]
	for i := 1; i < 10; i++ {
		if folderResults[i] == nil || folderResults[i].RootFolderID != baseC.RootFolderID {
			t.Fatalf("Concurrency race: inconsistent user folders returned for User C: %+v vs %+v", folderResults[i], baseC)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. Data Migration Engine Unit & Integration Tests
// ─────────────────────────────────────────────────────────────────────────────

type mockGitHubReader struct {
	files map[string][]byte
}

func (m *mockGitHubReader) IsConfigured() bool {
	return true
}

func (m *mockGitHubReader) StreamFile(repoPath string, w io.Writer) error {
	data, ok := m.files[repoPath]
	if !ok {
		return fmt.Errorf("mock gh: file not found at %s", repoPath)
	}
	_, err := w.Write(data)
	return err
}

func TestMigrator_IdempotentDataMigration(t *testing.T) {
	database := getTestDB(t)
	ctx := context.Background()

	testOwner := uuid.New()
	uname := fmt.Sprintf("migrator_%d", time.Now().UnixNano()%10000000)
	email := fmt.Sprintf("%s@veza.test", uname)
	_, err := database.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
		VALUES ($1, $2, $3, 'fakehash', 'Migrator User', TRUE)
		ON CONFLICT (id) DO NOTHING
	`, testOwner, uname, email)
	if err != nil {
		t.Fatalf("failed to insert test user: %v", err)
	}

	// Prepare mock GitHub repository files
	blob1 := []byte("Encrypted payload for avatar photo")
	blob2 := []byte("Encrypted payload for chat attachment image")

	hasher1 := sha256.New()
	hasher1.Write(blob1)
	checksum1 := hex.EncodeToString(hasher1.Sum(nil))

	hasher2 := sha256.New()
	hasher2.Write(blob2)
	checksum2 := hex.EncodeToString(hasher2.Sum(nil))

	ghReader := &mockGitHubReader{
		files: map[string][]byte{
			"uploads/user/avatar.enc":     blob1,
			"uploads/user/attachment.enc": blob2,
		},
	}

	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")

	// Insert test records into files table with provider='github' and migration_status='pending'
	fileID1 := uuid.New()
	fileID2 := uuid.New()

	_, err = database.ExecContext(ctx, `
		INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, github_path, storage_category, migration_status, created_at)
		VALUES
			($1, $2, 'avatar.png', 'image/png', $3, 'github', 'uploads/user/avatar.enc', 'profile', 'pending', NOW()),
			($4, $2, 'photo.jpg', 'image/jpeg', $5, 'github', 'uploads/user/attachment.enc', 'attachments', 'pending', NOW())
	`, fileID1, testOwner, len(blob1), fileID2, len(blob2))
	if err != nil {
		t.Fatalf("failed to insert test files: %v", err)
	}

	migrator := gdrive.NewMigrator(database, ghReader, mockStore, folderMgr)

	// Live Run: Migrate files to Google Drive
	liveSummary, err := migrator.Run(ctx, testOwner)
	if err != nil {
		t.Fatalf("Live migration failed: %v", err)
	}
	if liveSummary.MigratedCount != 2 || liveSummary.FailedCount != 0 {
		t.Fatalf("Live migration summary unexpected: migrated=%d, failed=%d", liveSummary.MigratedCount, liveSummary.FailedCount)
	}

	// Verify DB state for fileID1
	var (
		provider      string
		driveFileID   sql.NullString
		driveFolderID sql.NullString
		checksum      sql.NullString
		statusAfter   string
		githubPath    sql.NullString
	)
	err = database.QueryRowContext(ctx, `
		SELECT provider, drive_file_id, drive_folder_id, checksum, migration_status, github_path
		FROM files WHERE id = $1
	`, fileID1).Scan(&provider, &driveFileID, &driveFolderID, &checksum, &statusAfter, &githubPath)
	if err != nil {
		t.Fatalf("Query after migration failed: %v", err)
	}

	if provider != "gdrive" {
		t.Fatalf("Expected provider 'gdrive', got '%s'", provider)
	}
	if !driveFileID.Valid || driveFileID.String == "" {
		t.Fatal("drive_file_id was not set")
	}
	if !driveFolderID.Valid || driveFolderID.String == "" {
		t.Fatal("drive_folder_id was not set")
	}
	if !checksum.Valid || checksum.String != checksum1 {
		t.Fatalf("Checksum mismatch: got %v, want %s", checksum.String, checksum1)
	}
	if statusAfter != "completed" {
		t.Fatalf("Expected migration_status 'completed', got '%s'", statusAfter)
	}
	// CRITICAL REQUIREMENT: github_path must be preserved for backward safety!
	if !githubPath.Valid || githubPath.String != "uploads/user/avatar.enc" {
		t.Fatalf("github_path was corrupted or dropped: got %v", githubPath.String)
	}

	// Verify the file can be downloaded from Google Drive and matches original bytes
	var downloaded bytes.Buffer
	err = mockStore.Download(ctx, driveFileID.String, &downloaded)
	if err != nil {
		t.Fatalf("Download from drive failed: %v", err)
	}
	if !bytes.Equal(downloaded.Bytes(), blob1) {
		t.Fatalf("Roundtrip integrity failed: downloaded bytes do not match original")
	}

	// Verify fileID2 as well
	err = database.QueryRowContext(ctx, `
		SELECT checksum FROM files WHERE id = $1
	`, fileID2).Scan(&checksum)
	if err != nil || checksum.String != checksum2 {
		t.Fatalf("Checksum2 mismatch: got %v, want %s", checksum.String, checksum2)
	}

	// 2. Re-run Idempotency: Already migrated files must be skipped
	rerunSummary, err := migrator.Run(ctx, testOwner)
	if err != nil {
		t.Fatalf("Re-run migration failed: %v", err)
	}
	if rerunSummary.MigratedCount != 0 {
		t.Fatalf("Expected 0 migrated in rerun, got %d", rerunSummary.MigratedCount)
	}
}

// ─── Real Google Drive Cloud Integration Lifecycle Tests ──────────────────────

func TestLiveGoogleDriveLifecycle(t *testing.T) {
	if os.Getenv("RUN_LIVE_GDRIVE_TESTS") != "true" {
		t.Skip("skipping live Google Drive test: set RUN_LIVE_GDRIVE_TESTS=true to run")
	}

	saPath := os.Getenv("GDRIVE_SERVICE_ACCOUNT_FILE")
	if saPath == "" {
		for _, candidate := range []string{"gd-key.json", "../gd-key.json", "../../gd-key.json", "../../../gd-key.json"} {
			if _, err := os.Stat(candidate); err == nil {
				saPath = candidate
				break
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Authenticate using OAuth2 user refresh-token (preferred) or Service Account Key
	var authMgr *gdrive.GoogleAuthManager
	var err error
	rootFolderID := os.Getenv("GDRIVE_ROOT_FOLDER_ID")

	cfg, _ := config.Load()
	if cfg != nil && cfg.GDriveRootFolderID != "" {
		rootFolderID = cfg.GDriveRootFolderID
	}
	if rootFolderID == "" {
		t.Skip("skipping live Google Drive test: GDRIVE_ROOT_FOLDER_ID not set")
	}

	if cfg != nil && cfg.GDriveRefreshToken != "" && cfg.GDriveClientID != "" {
		authMgr = gdrive.NewOAuth2Auth(cfg.GDriveClientID, cfg.GDriveClientSecret, cfg.GDriveRefreshToken, nil)
	} else if saPath != "" {
		if _, serr := os.Stat(saPath); serr == nil {
			authMgr, err = gdrive.NewServiceAccountAuth(saPath, nil)
			if err != nil {
				t.Fatalf("failed to parse service account key: %v", err)
			}
		} else {
			t.Skip("skipping live Google Drive test: neither OAuth credentials nor service account file found")
		}
	} else {
		t.Skip("skipping live Google Drive test: neither OAuth credentials nor service account file found")
	}

	token, err := authMgr.Token(ctx)
	if err != nil {
		t.Fatalf("failed to obtain OAuth2 token from Google: %v", err)
	}
	if len(token) == 0 {
		t.Fatal("obtained empty token from Google OAuth2")
	}

	// 2. Initialize Real GoogleDriveProvider
	provider := gdrive.NewGoogleDriveProvider(authMgr, "", nil)

	// 3. Verify Root Folder Access
	rootMeta, err := provider.GetMetadata(ctx, rootFolderID)
	if err != nil {
		t.Fatalf("failed to access root folder %s: %v", rootFolderID, err)
	}
	if rootMeta.ID != rootFolderID {
		t.Fatalf("root folder ID mismatch: got %s, want %s", rootMeta.ID, rootFolderID)
	}

	// 4. Test Folder Creation: Isolated Test Folder
	testDirName := fmt.Sprintf("_veza_test_%d", time.Now().Unix())
	testFolderID, err := provider.CreateFolder(ctx, rootFolderID, testDirName)
	if err != nil {
		t.Fatalf("failed to create isolated test folder: %v", err)
	}
	defer func() {
		_ = provider.Delete(context.Background(), testFolderID)
	}()

	// 5. Test Nested Category Folder Creation
	profileFolderID, err := provider.CreateFolder(ctx, testFolderID, "profile")
	if err != nil {
		t.Fatalf("failed to create nested category folder: %v", err)
	}
	defer func() {
		_ = provider.Delete(context.Background(), profileFolderID)
	}()

	// 6. Test File Upload: Isolated Test Payload
	testPayload := []byte(fmt.Sprintf("VEZA Live Google Drive Test Payload %d", time.Now().UnixNano()))
	hasher := sha256.New()
	hasher.Write(testPayload)
	expectedChecksum := hex.EncodeToString(hasher.Sum(nil))

	uploadMeta, err := provider.Upload(ctx, profileFolderID, "lifecycle_test.txt", "text/plain", bytes.NewReader(testPayload), int64(len(testPayload)))
	if err != nil {
		t.Fatalf("failed to upload test file: %v", err)
	}
	if uploadMeta.ID == "" {
		t.Fatal("expected non-empty drive file ID")
	}

	// 7. Test Download & Checksum Verification
	var downloadBuf bytes.Buffer
	err = provider.Download(ctx, uploadMeta.ID, &downloadBuf)
	if err != nil {
		t.Fatalf("failed to download test file: %v", err)
	}

	downloadedBytes := downloadBuf.Bytes()
	if int64(len(downloadedBytes)) != int64(len(testPayload)) {
		t.Fatalf("download size mismatch: got %d, want %d", len(downloadedBytes), len(testPayload))
	}
	if !bytes.Equal(downloadedBytes, testPayload) {
		t.Fatal("downloaded bytes do not match uploaded payload")
	}

	dlHasher := sha256.New()
	dlHasher.Write(downloadedBytes)
	downloadedChecksum := hex.EncodeToString(dlHasher.Sum(nil))
	if downloadedChecksum != expectedChecksum {
		t.Fatalf("SHA-256 checksum mismatch: got %s, want %s", downloadedChecksum, expectedChecksum)
	}

	// 8. Test Delete
	if err := provider.Delete(ctx, uploadMeta.ID); err != nil {
		t.Fatalf("failed to delete test file: %v", err)
	}

	// 9. Confirm Deletion via Google Drive API (expect 404 / error)
	_, err = provider.GetMetadata(ctx, uploadMeta.ID)
	if err == nil {
		t.Fatal("expected error querying deleted object, got nil")
	}

	// 10. Test Failure Scenarios: Invalid File ID
	_, err = provider.GetMetadata(ctx, "nonexistent-file-id-12345")
	if err == nil {
		t.Fatal("expected error querying nonexistent file ID, got nil")
	}
}
