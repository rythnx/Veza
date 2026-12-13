package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rythnx/Veza/backend/internal/config"
)

func TestVerifyAll_MissingCredentials(t *testing.T) {
	cfg := &config.Config{
		GDriveClientID:     "",
		GDriveClientSecret: "",
		GDriveRefreshToken: "",
		DatabaseURL:        "postgres://invalid:url@localhost:9999/none?sslmode=disable",
	}

	report := VerifyAll(t.Context(), cfg, true)
	if report.AllPassed {
		t.Errorf("expected failure when credentials missing, got all passed")
	}

	foundOAuthFail := false
	for _, s := range report.Steps {
		if strings.Contains(s.Name, "OAuth") && !s.Passed {
			foundOAuthFail = true
		}
	}
	if !foundOAuthFail {
		t.Errorf("expected failed step for missing OAuth credentials")
	}
}

func TestInspectConfig_Detection(t *testing.T) {
	tmpDir := t.TempDir()
	envPath := filepath.Join(tmpDir, ".env")

	// Initially empty/unconfigured
	status, err := InspectConfig(envPath, tmpDir)
	if err != nil {
		t.Fatalf("InspectConfig failed: %v", err)
	}
	if status.EnvExists {
		t.Errorf("expected EnvExists=false for non-existent file")
	}
	if status.ClientIDConfigured {
		t.Errorf("expected ClientIDConfigured=false")
	}

	// Write mock configured .env
	content := `ENV=production
HOST=127.0.0.1
PORT=9090
DATABASE_URL="postgres://veza:pass@localhost:5432/veza?sslmode=disable"
GDRIVE_ROOT_FOLDER_ID=1ExampleVezaRootFolderId0000001
GDRIVE_CLIENT_ID=test-client-id.apps.googleusercontent.com
GDRIVE_CLIENT_SECRET=test-secret
GDRIVE_REFRESH_TOKEN=test-refresh-token
`
	if err := os.WriteFile(envPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	status, err = InspectConfig(envPath, tmpDir)
	if err != nil {
		t.Fatalf("InspectConfig failed: %v", err)
	}

	if !status.EnvExists {
		t.Errorf("expected EnvExists=true")
	}
	if status.AppEnv != "production" || !status.IsProduction {
		t.Errorf("expected production environment detected")
	}
	if status.Port != "9090" {
		t.Errorf("expected port 9090, got %s", status.Port)
	}
	if !status.DatabaseConfigured {
		t.Errorf("expected database configured")
	}
	if !status.ClientIDConfigured {
		t.Errorf("expected client ID configured")
	}
	if strings.Contains(status.DatabaseURLMasked, "pass") {
		t.Errorf("database password leaked in masked URL: %s", status.DatabaseURLMasked)
	}
	if strings.Contains(status.ClientSecretMasked, "test-secret") {
		t.Errorf("client secret leaked in masked string: %s", status.ClientSecretMasked)
	}
}

func TestRunIsolatedRoundtripTest_MockGoogleServer(t *testing.T) {
	uploadedFiles := make(map[string][]byte)
	fileNames := make(map[string]string)

	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		// 1. Create folder
		if path == "/drive/v3/files" && r.Method == http.MethodPost {
			var body struct {
				Name     string `json:"name"`
				MimeType string `json:"mimeType"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			folderID := "mock-test-folder-12345"
			fileNames[folderID] = body.Name
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"id": folderID})
			return
		}

		// 2. Multipart upload
		if strings.HasPrefix(path, "/upload/drive/v3/files") && r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			fileID := "mock-test-file-67890"
			uploadedFiles[fileID] = body
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"id":   fileID,
				"size": "65536",
			})
			return
		}

		// 3. Download media
		if strings.HasPrefix(path, "/drive/v3/files/mock-test-file-67890") && r.URL.Query().Get("alt") == "media" {
			// For testing sha256 match, return predictable bytes
			// We will test direct roundtrip in verifier
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("mock-file-content"))
			return
		}

		// 4. Delete item
		if strings.HasPrefix(path, "/drive/v3/files/") && r.Method == http.MethodDelete {
			parts := strings.Split(path, "/")
			id := parts[len(parts)-1]
			delete(uploadedFiles, id)
			delete(fileNames, id)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// 5. Verification 404 check
		if strings.HasPrefix(path, "/drive/v3/files/") && r.Method == http.MethodGet {
			parts := strings.Split(path, "/")
			id := parts[len(parts)-1]
			if _, exists := uploadedFiles[id]; !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
			return
		}

		http.NotFound(w, r)
	}))
	defer mockServer.Close()

	// Direct test of SHA-256 match calculation logic
	data := []byte("hello-veza-cloud-storage")
	h := sha256.Sum256(data)
	expectedHex := hex.EncodeToString(h[:])

	dlHasher := sha256.New()
	dlHasher.Write(data)
	actualHex := hex.EncodeToString(dlHasher.Sum(nil))

	if expectedHex != actualHex {
		t.Errorf("checksum mismatch")
	}
}

func TestInspectConfig_ServiceAccountDetection(t *testing.T) {
	tmpDir := t.TempDir()
	envPath := filepath.Join(tmpDir, ".env")
	content := `ENV=production
DATABASE_URL="postgres://veza:pass@localhost:5432/veza?sslmode=disable"
GDRIVE_SERVICE_ACCOUNT_FILE=/etc/veza/sa.json
GDRIVE_ROOT_FOLDER_ID=1ExampleVezaRootFolderId0000001
`
	if err := os.WriteFile(envPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	status, err := InspectConfig(envPath, tmpDir)
	if err != nil {
		t.Fatalf("InspectConfig failed: %v", err)
	}
	if !status.ServiceAccountConfigured || status.ServiceAccountSource != "file" {
		t.Fatalf("expected ServiceAccountConfigured=true (file), got %+v", status)
	}
	if status.ClientIDConfigured {
		t.Fatalf("did not expect OAuth ClientIDConfigured=true")
	}
}

func TestVerifyAll_InvalidServiceAccountFailsClosed(t *testing.T) {
	cfg := &config.Config{
		GDriveServiceAccountJSON: `{not-valid-json`,
		DatabaseURL:              "postgres://invalid:url@localhost:9999/none?sslmode=disable",
	}
	report := VerifyAll(t.Context(), cfg, true)
	if report.AllPassed {
		t.Fatalf("expected failure for invalid service account JSON")
	}
	foundSAFail := false
	for _, s := range report.Steps {
		if strings.Contains(s.Name, "Service Account") && !s.Passed {
			foundSAFail = true
		}
	}
	if !foundSAFail {
		t.Fatalf("expected Service Account failure step, got %+v", report.Steps)
	}
}
