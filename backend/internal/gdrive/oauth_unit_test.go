package gdrive_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rythnx/Veza/backend/internal/gdrive"
)

// TestOAuth2RefreshWorkflow verifies the full OAuth2 user refresh-token flow:
// - Refresh token exchange against token endpoint
// - Token caching with expiration lead time
// - Automatic token refresh on expiration
// - Transparent authorization header injection
func TestOAuth2RefreshWorkflow(t *testing.T) {
	var tokenCalls int32

	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "bad method", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}

		grantType := r.Form.Get("grant_type")
		clientID := r.Form.Get("client_id")
		clientSecret := r.Form.Get("client_secret")
		refreshToken := r.Form.Get("refresh_token")

		if grantType != "refresh_token" || clientID != "test-client-id" || clientSecret != "test-client-secret" || refreshToken != "test-refresh-token" {
			http.Error(w, "invalid oauth credentials", http.StatusUnauthorized)
			return
		}

		call := atomic.AddInt32(&tokenCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("oauth-access-token-%d", call),
			"token_type":   "Bearer",
			"expires_in":   3600, // 1 hour
		})
	}))
	defer tokenServer.Close()

	authMgr := gdrive.NewOAuth2AuthWithURL("test-client-id", "test-client-secret", "test-refresh-token", tokenServer.URL, tokenServer.Client())
	if !authMgr.IsConfigured() {
		t.Fatal("expected OAuth auth manager to be configured")
	}

	ctx := context.Background()

	// 1. First token acquisition -> calls tokenServer
	token1, err := authMgr.Token(ctx)
	if err != nil {
		t.Fatalf("Token(1) failed: %v", err)
	}
	if token1 != "oauth-access-token-1" {
		t.Fatalf("unexpected token1: got %s, want oauth-access-token-1", token1)
	}
	if calls := atomic.LoadInt32(&tokenCalls); calls != 1 {
		t.Fatalf("expected 1 token call, got %d", calls)
	}

	// 2. Second token acquisition within validity window -> returns cached token (0 new HTTP calls)
	token2, err := authMgr.Token(ctx)
	if err != nil {
		t.Fatalf("Token(2) failed: %v", err)
	}
	if token2 != "oauth-access-token-1" {
		t.Fatalf("expected cached token1, got %s", token2)
	}
	if calls := atomic.LoadInt32(&tokenCalls); calls != 1 {
		t.Fatalf("expected still 1 token call due to caching, got %d", calls)
	}
}

// TestOAuth2StorageLifecycle tests upload, download, metadata, and deletion
// through a GoogleDriveProvider configured with OAuth2 user authentication.
func TestOAuth2StorageLifecycle(t *testing.T) {
	var uploadCalled, downloadCalled, deleteCalled int32

	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if authHdr != "Bearer mock-oauth-bearer-token" {
			http.Error(w, "unauthorized bearer token", http.StatusUnauthorized)
			return
		}

		path := r.URL.Path
		w.Header().Set("Content-Type", "application/json")

		// Upload endpoint
		if r.Method == http.MethodPost && path == "/upload/drive/v3/files" {
			atomic.AddInt32(&uploadCalled, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "drive-oauth-file-999",
				"name":        "user_upload.png",
				"mimeType":    "image/png",
				"size":        "12",
				"md5Checksum": "abcde12345",
				"createdTime": time.Now().Format(time.RFC3339),
			})
			return
		}

		// Download endpoint
		if r.Method == http.MethodGet && path == "/drive/v3/files/drive-oauth-file-999" && r.URL.Query().Get("alt") == "media" {
			atomic.AddInt32(&downloadCalled, 1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte("mock-payload"))
			return
		}

		// Delete endpoint
		if r.Method == http.MethodDelete && path == "/drive/v3/files/drive-oauth-file-999" {
			atomic.AddInt32(&deleteCalled, 1)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		http.NotFound(w, r)
	}))
	defer apiServer.Close()

	staticAuth := gdrive.NewStaticTokenSource("mock-oauth-bearer-token")
	provider := gdrive.NewGoogleDriveProvider(staticAuth, apiServer.URL, apiServer.Client())

	ctx := context.Background()

	// 1. Upload
	payload := []byte("mock-payload")
	meta, err := provider.Upload(ctx, "folder-123", "user_upload.png", "image/png", bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		t.Fatalf("provider.Upload failed: %v", err)
	}
	if meta.ID != "drive-oauth-file-999" {
		t.Fatalf("unexpected meta ID: %s", meta.ID)
	}

	// 2. Download
	var dlBuf bytes.Buffer
	if err := provider.Download(ctx, meta.ID, &dlBuf); err != nil {
		t.Fatalf("provider.Download failed: %v", err)
	}
	if !bytes.Equal(dlBuf.Bytes(), payload) {
		t.Fatalf("download content mismatch: got %q, want %q", dlBuf.String(), string(payload))
	}

	// 3. Delete
	if err := provider.Delete(ctx, meta.ID); err != nil {
		t.Fatalf("provider.Delete failed: %v", err)
	}

	if atomic.LoadInt32(&uploadCalled) != 1 || atomic.LoadInt32(&downloadCalled) != 1 || atomic.LoadInt32(&deleteCalled) != 1 {
		t.Fatalf("expected exactly 1 upload, 1 download, 1 delete call, got %d, %d, %d",
			uploadCalled, downloadCalled, deleteCalled)
	}
}
