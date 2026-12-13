package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ConfigStatus holds the high-level configuration state with secrets redacted.
type ConfigStatus struct {
	EnvPath                  string
	EnvExists                bool
	GitignoreCovered         bool
	DatabaseConfigured       bool
	DatabaseURLMasked        string
	RootFolderID             string
	ServiceAccountConfigured bool
	ServiceAccountSource     string
	ClientIDConfigured       bool
	ClientSecretMasked       string
	RefreshTokenMasked       string
	IsDev                    bool
	IsProduction             bool
	AppEnv                   string
	Host                     string
	Port                     string
}

// ReadEnv parses a .env file, returning key-value pairs and raw lines for preservation.
func ReadEnv(path string) (map[string]string, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]string), []string{}, nil
		}
		return nil, nil, err
	}

	kv := make(map[string]string)
	var rawLines []string

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		rawLines = append(rawLines, line)

		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		parts := strings.SplitN(trimmed, "=", 2)
		if len(parts) == 2 {
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			v = strings.Trim(v, `"'`)
			kv[k] = v
		}
	}

	return kv, rawLines, scanner.Err()
}

// UpdateEnvAtomic modifies or appends keys in the target .env file atomically, preserving
// comments, order, and unrelated variables. Creates a backup before updating.
func UpdateEnvAtomic(envPath string, updates map[string]string) error {
	if err := writeEnvAtomicFile(envPath, updates); err != nil {
		return err
	}
	// Synchronize to peer env atomically (root .env <-> backend/.env)
	syncPeerEnv(envPath, updates)
	return nil
}

func writeEnvAtomicFile(envPath string, updates map[string]string) error {
	for k, v := range updates {
		if k == "" || strings.ContainsAny(k, "=\r\n") {
			return fmt.Errorf("invalid env key %q", k)
		}
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("env value for %s cannot contain newlines", k)
		}
	}

	dir := filepath.Dir(envPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create env directory: %w", err)
	}

	var originalContent []byte
	var rawLines []string
	hasOriginal := false

	if data, err := os.ReadFile(envPath); err == nil {
		originalContent = data
		hasOriginal = true
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			rawLines = append(rawLines, scanner.Text())
		}
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("scan existing env file: %w", err)
		}
	}

	// 1. Create a safe rollback backup if original existed
	var backupPath string
	if hasOriginal {
		backupPath = fmt.Sprintf("%s.backup.%d", envPath, time.Now().UnixNano())
		if err := os.WriteFile(backupPath, originalContent, 0600); err != nil {
			return fmt.Errorf("create backup before writing: %w", err)
		}
	}

	// 2. In-place update of existing lines
	foundKeys := make(map[string]bool)
	updatedLines := make([]string, len(rawLines))
	copy(updatedLines, rawLines)

	for i, line := range updatedLines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		for key, val := range updates {
			// Matches: KEY=value or # KEY=value or export KEY=value
			pattern := fmt.Sprintf(`^(#\s*|export\s+)?%s\s*=.*$`, regexp.QuoteMeta(key))
			matched, _ := regexp.MatchString(pattern, trimmed)
			if matched {
				quote := ""
				if strings.ContainsAny(val, " #\"'") {
					quote = `"`
				}
				updatedLines[i] = fmt.Sprintf("%s=%s%s%s", key, quote, val, quote)
				foundKeys[key] = true
			}
		}
	}

	// 3. Append any keys that did not already exist
	for key, val := range updates {
		if !foundKeys[key] {
			quote := ""
			if strings.ContainsAny(val, " #\"'") {
				quote = `"`
			}
			updatedLines = append(updatedLines, fmt.Sprintf("%s=%s%s%s", key, quote, val, quote))
		}
	}

	newContent := strings.Join(updatedLines, "\n")
	if !strings.HasSuffix(newContent, "\n") {
		newContent += "\n"
	}

	// 4. Write atomically to temporary file in same directory
	tmpPath := fmt.Sprintf("%s.tmp.%d", envPath, time.Now().UnixNano())
	tmpFile, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		if backupPath != "" {
			_ = os.Remove(backupPath)
		}
		return fmt.Errorf("open temp env file: %w", err)
	}

	if _, err := tmpFile.WriteString(newContent); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		if backupPath != "" {
			_ = os.Remove(backupPath)
		}
		return fmt.Errorf("write temp env file: %w", err)
	}

	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		if backupPath != "" {
			_ = os.Remove(backupPath)
		}
		return fmt.Errorf("sync temp env file: %w", err)
	}
	tmpFile.Close()

	// 5. Atomic Rename
	if err := os.Rename(tmpPath, envPath); err != nil {
		_ = os.Remove(tmpPath)
		if backupPath != "" {
			// Rollback
			_ = os.WriteFile(envPath, originalContent, 0600)
			_ = os.Remove(backupPath)
		}
		return fmt.Errorf("atomic rename failed: %w", err)
	}

	// Ensure permissions strictly 0600
	_ = os.Chmod(envPath, 0600)

	// Clean up temporary backup on success
	if backupPath != "" {
		_ = os.Remove(backupPath)
	}

	return nil
}

// syncPeerEnv keeps backend/.env and root .env synchronized without infinite recursion.
func syncPeerEnv(sourceEnvPath string, updates map[string]string) {
	cleanSource := filepath.Clean(sourceEnvPath)
	var peerPath string

	if strings.HasSuffix(cleanSource, filepath.Join("backend", ".env")) {
		// If backend/.env was updated, sync to root .env
		peerPath = filepath.Clean(filepath.Join(filepath.Dir(cleanSource), "..", ".env"))
	} else if filepath.Base(cleanSource) == ".env" {
		// If root .env was updated, sync to backend/.env
		peerPath = filepath.Clean(filepath.Join(filepath.Dir(cleanSource), "backend", ".env"))
	}

	if peerPath != "" && peerPath != cleanSource {
		if _, err := os.Stat(peerPath); err == nil {
			_ = writeEnvAtomicFile(peerPath, updates)
		}
	}
}

// CheckGitignore confirms whether .env and .env.backup are safely covered in .gitignore.
func CheckGitignore(repoRoot string) (bool, error) {
	giPath := filepath.Join(repoRoot, ".gitignore")
	data, err := os.ReadFile(giPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}

	content := string(data)
	lines := strings.Split(content, "\n")
	covered := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == ".env" || trimmed == "*.env" || trimmed == ".env*" {
			covered = true
			break
		}
	}
	return covered, nil
}

// RedactSecret returns a safe masked string for display.
func RedactSecret(val string) string {
	if val == "" {
		return "[Not Set]"
	}
	if len(val) <= 4 {
		return "••••"
	}
	return fmt.Sprintf("•••••••• (len %d, hidden)", len(val))
}

// InspectConfig reads and analyzes the configuration status.
func InspectConfig(envPath, repoRoot string) (*ConfigStatus, error) {
	status := &ConfigStatus{
		EnvPath: envPath,
	}

	kv, _, err := ReadEnv(envPath)
	if err != nil {
		return nil, err
	}

	if _, statErr := os.Stat(envPath); statErr == nil {
		status.EnvExists = true
	}

	giCovered, _ := CheckGitignore(repoRoot)
	status.GitignoreCovered = giCovered

	status.AppEnv = kv["ENV"]
	if status.AppEnv == "" {
		status.AppEnv = "development"
	}
	status.IsDev = status.AppEnv == "development"
	status.IsProduction = status.AppEnv == "production"

	status.Host = kv["HOST"]
	if status.Host == "" {
		status.Host = "0.0.0.0"
	}
	status.Port = kv["PORT"]
	if status.Port == "" {
		status.Port = "8080"
	}

	dbURL := kv["DATABASE_URL"]
	if dbURL != "" {
		status.DatabaseConfigured = true
		status.DatabaseURLMasked = maskURL(dbURL)
	}

	status.RootFolderID = kv["GDRIVE_ROOT_FOLDER_ID"]
	if kv["GDRIVE_SERVICE_ACCOUNT_JSON"] != "" {
		status.ServiceAccountConfigured = true
		status.ServiceAccountSource = "json"
	} else if kv["GDRIVE_SERVICE_ACCOUNT_FILE"] != "" {
		status.ServiceAccountConfigured = true
		status.ServiceAccountSource = "file"
	}
	clientID := kv["GDRIVE_CLIENT_ID"]
	clientSecret := kv["GDRIVE_CLIENT_SECRET"]
	refreshToken := kv["GDRIVE_REFRESH_TOKEN"]

	if clientID != "" {
		status.ClientIDConfigured = true
	}
	status.ClientSecretMasked = RedactSecret(clientSecret)
	status.RefreshTokenMasked = RedactSecret(refreshToken)

	return status, nil
}

func maskURL(rawURL string) string {
	if !strings.Contains(rawURL, "@") {
		return rawURL
	}
	parts := strings.SplitN(rawURL, "@", 2)
	prefix := parts[0]
	suffix := parts[1]
	protoParts := strings.SplitN(prefix, "://", 2)
	if len(protoParts) == 2 {
		return fmt.Sprintf("%s://****:****@%s", protoParts[0], suffix)
	}
	return fmt.Sprintf("****@%s", suffix)
}
