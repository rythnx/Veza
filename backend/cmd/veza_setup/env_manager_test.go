package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateEnvAtomic_PreservationAndNoDuplicates(t *testing.T) {
	tmpDir := t.TempDir()
	envPath := filepath.Join(tmpDir, ".env")

	initialContent := `# Initial VEZA Configuration
ENV=development
HOST=0.0.0.0
PORT=8080

# Storage
GDRIVE_ROOT_FOLDER_NAME=Veza-Cloud
GDRIVE_ROOT_FOLDER_ID=old-root-id
# GDRIVE_REFRESH_TOKEN=
`
	if err := os.WriteFile(envPath, []byte(initialContent), 0644); err != nil {
		t.Fatalf("failed to write initial env: %v", err)
	}

	updates := map[string]string{
		"GDRIVE_ROOT_FOLDER_ID": "1ExampleVezaRootFolderId0000001",
		"GDRIVE_CLIENT_ID":      "new-client-id.apps.googleusercontent.com",
		"GDRIVE_REFRESH_TOKEN":  "new-refresh-token-12345",
		"NEW_SETTING":           "hello world with spaces",
	}

	if err := UpdateEnvAtomic(envPath, updates); err != nil {
		t.Fatalf("UpdateEnvAtomic failed: %v", err)
	}

	// 1. Verify file permissions are 0600
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	perm := info.Mode().Perm()
	if perm != 0600 {
		t.Errorf("expected permissions 0600, got %o", perm)
	}

	// 2. Read updated content
	kv, lines, err := ReadEnv(envPath)
	if err != nil {
		t.Fatalf("ReadEnv failed: %v", err)
	}

	// 3. Verify preserved variables
	if kv["ENV"] != "development" {
		t.Errorf("expected ENV=development preserved, got %q", kv["ENV"])
	}
	if kv["HOST"] != "0.0.0.0" {
		t.Errorf("expected HOST=0.0.0.0 preserved, got %q", kv["HOST"])
	}
	if kv["PORT"] != "8080" {
		t.Errorf("expected PORT=8080 preserved, got %q", kv["PORT"])
	}

	// 4. Verify updated variables
	if kv["GDRIVE_ROOT_FOLDER_ID"] != "1ExampleVezaRootFolderId0000001" {
		t.Errorf("expected updated folder ID, got %q", kv["GDRIVE_ROOT_FOLDER_ID"])
	}
	if kv["GDRIVE_REFRESH_TOKEN"] != "new-refresh-token-12345" {
		t.Errorf("expected updated refresh token, got %q", kv["GDRIVE_REFRESH_TOKEN"])
	}
	if kv["NEW_SETTING"] != "hello world with spaces" {
		t.Errorf("expected NEW_SETTING appended, got %q", kv["NEW_SETTING"])
	}

	// 5. Verify NO DUPLICATE keys
	keyCount := make(map[string]int)
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		parts := strings.SplitN(trimmed, "=", 2)
		if len(parts) == 2 {
			k := strings.TrimSpace(parts[0])
			keyCount[k]++
		}
	}

	for k, count := range keyCount {
		if count > 1 {
			t.Errorf("duplicate key detected for %q (count: %d)", k, count)
		}
	}

	// 6. Verify comments are preserved
	hasComment := false
	for _, l := range lines {
		if strings.Contains(l, "# Initial VEZA Configuration") {
			hasComment = true
			break
		}
	}
	if !hasComment {
		t.Errorf("comments were stripped from .env")
	}
}

func TestRedactSecret(t *testing.T) {
	if s := RedactSecret(""); s != "[Not Set]" {
		t.Errorf("expected [Not Set], got %q", s)
	}

	secret := "super-secret-oauth-refresh-token-12345"
	redacted := RedactSecret(secret)

	// Must never leak secret text
	if strings.Contains(redacted, secret) || strings.Contains(redacted, "oauth") {
		t.Errorf("RedactSecret leaked plaintext: %q", redacted)
	}

	if !strings.Contains(redacted, "hidden") || !strings.Contains(redacted, "len") {
		t.Errorf("expected safe length indicator, got %q", redacted)
	}
}

func TestCheckGitignore(t *testing.T) {
	tmpDir := t.TempDir()

	// Initially no .gitignore
	covered, err := CheckGitignore(tmpDir)
	if err != nil || covered {
		t.Errorf("expected not covered when .gitignore is missing")
	}

	// With .gitignore covering .env
	giContent := "node_modules/\n.env\n*.tmp\n"
	if err := os.WriteFile(filepath.Join(tmpDir, ".gitignore"), []byte(giContent), 0644); err != nil {
		t.Fatal(err)
	}

	covered, err = CheckGitignore(tmpDir)
	if err != nil || !covered {
		t.Errorf("expected covered when .env is listed in .gitignore")
	}
}
