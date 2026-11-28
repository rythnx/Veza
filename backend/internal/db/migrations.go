package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
)

var (
	ErrMigrationDirectoryNotFound = errors.New("required database migration directory not found")
	ErrMigrationExecutionFailed   = errors.New("database migration execution failed")
	ErrMigrationChecksumMismatch  = errors.New("applied database migration checksum mismatch")
	ErrPendingMigrationsFound     = errors.New("pending database migrations detected; manual migration required")
	ErrAppliedMigrationMissing    = errors.New("previously applied migration file missing from disk")
)

// MigrationStatus tracks the health and progress of schema migrations.
type MigrationStatus struct {
	AppliedCount int    `json:"applied_count"`
	TotalCount   int    `json:"total_count"`
	LastVersion  string `json:"last_version"`
	IsHealthy    bool   `json:"is_healthy"`
	LastError    string `json:"last_error,omitempty"`
}

var globalMigrationStatus atomic.Value

func init() {
	globalMigrationStatus.Store(MigrationStatus{IsHealthy: true})
}

// SetMigrationHealthy updates the global migration health state.
func SetMigrationHealthy(healthy bool, errMsg string) {
	globalMigrationStatus.Store(MigrationStatus{
		IsHealthy: healthy,
		LastError: errMsg,
	})
}

// GetMigrationStatus retrieves the current migration health status.
func GetMigrationStatus() MigrationStatus {
	v := globalMigrationStatus.Load()
	if v == nil {
		return MigrationStatus{IsHealthy: true}
	}
	return v.(MigrationStatus)
}

func findMigrationsDir(customDir string) (string, error) {
	if customDir != "" {
		if stat, err := os.Stat(customDir); err == nil && stat.IsDir() {
			return customDir, nil
		}
		return "", fmt.Errorf("custom migration directory not found: %s", customDir)
	}

	candidates := []string{
		"migrations",
		"backend/migrations",
		"../migrations",
		"../../migrations",
	}

	for _, c := range candidates {
		if stat, err := os.Stat(c); err == nil && stat.IsDir() {
			// Verify it contains at least 001_initial_schema.sql
			checkFile := filepath.Join(c, "001_initial_schema.sql")
			if _, ferr := os.Stat(checkFile); ferr == nil {
				return c, nil
			}
		}
	}

	return "", fmt.Errorf("searched candidate paths: %s", strings.Join(candidates, ", "))
}

// stripTransactionControl removes top-level BEGIN and COMMIT transaction control statements
// so that migrations can execute safely inside an existing database transaction managed by Go.
// SQL files on disk are not modified, preserving SHA-256 checksum integrity.
func stripTransactionControl(content string) string {
	lines := strings.Split(content, "\n")
	var cleaned []string
	inDollarQuote := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.Count(line, "$$")%2 != 0 {
			inDollarQuote = !inDollarQuote
		}

		if !inDollarQuote {
			upper := strings.ToUpper(trimmed)
			if upper == "BEGIN;" || upper == "BEGIN TRANSACTION;" ||
				upper == "COMMIT;" || upper == "COMMIT TRANSACTION;" {
				cleaned = append(cleaned, "-- [STRIPPED] "+line)
				continue
			}
		}
		cleaned = append(cleaned, line)
	}
	return strings.Join(cleaned, "\n")
}

// RunMigrations discovers, validates, and runs pending migrations in order, recording versions in schema_migrations.
// When autoMigrate is false, it validates the migration directory, applied checksums, and ensures no migrations
// are pending, returning ErrPendingMigrationsFound if manual migration is required.
func (db *DB) RunMigrations(ctx context.Context, customDir string, autoMigrate bool) (*MigrationStatus, error) {
	// 1. Locate migrations directory
	migDir, err := findMigrationsDir(customDir)
	if err != nil {
		SetMigrationHealthy(false, "migration directory not found")
		return nil, fmt.Errorf("%w: %v", ErrMigrationDirectoryNotFound, err)
	}

	// 2. Ensure schema_migrations table exists
	_, err = db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version     VARCHAR(64) PRIMARY KEY,
			applied_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
			checksum    VARCHAR(64) NOT NULL
		);
	`)
	if err != nil {
		SetMigrationHealthy(false, "failed to initialize schema_migrations table")
		return nil, fmt.Errorf("create schema_migrations table: %w", err)
	}

	// 3. Find and sort all .sql migration files
	entries, err := os.ReadDir(migDir)
	if err != nil {
		SetMigrationHealthy(false, "failed to read migration directory")
		return nil, fmt.Errorf("read migration dir %s: %w", migDir, err)
	}

	var sqlFiles []string
	diskFileMap := make(map[string]bool)
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			sqlFiles = append(sqlFiles, entry.Name())
			diskFileMap[entry.Name()] = true
		}
	}
	sort.Strings(sqlFiles)

	if len(sqlFiles) == 0 {
		SetMigrationHealthy(false, "no SQL migration files found in directory")
		return nil, fmt.Errorf("%w: directory %s contains no .sql files", ErrMigrationDirectoryNotFound, migDir)
	}

	// 4. Query already applied migrations
	applied := make(map[string]string)
	rows, err := db.QueryContext(ctx, "SELECT version, checksum FROM schema_migrations")
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			SetMigrationHealthy(false, "failed to query schema_migrations")
			return nil, fmt.Errorf("query schema_migrations: %w", err)
		}
	} else {
		defer rows.Close()
		for rows.Next() {
			var v, cs string
			if err := rows.Scan(&v, &cs); err != nil {
				SetMigrationHealthy(false, "failed to scan schema_migrations")
				return nil, fmt.Errorf("scan schema_migrations: %w", err)
			}
			applied[v] = cs
		}
		if err := rows.Err(); err != nil {
			SetMigrationHealthy(false, "error iterating schema_migrations")
			return nil, fmt.Errorf("iterate schema_migrations: %w", err)
		}
	}

	// 5. Verify integrity of already applied migrations against disk files
	// 5a. Detect if any applied migration file is missing from disk
	for v := range applied {
		if !diskFileMap[v] {
			msg := fmt.Sprintf("applied migration %s missing from disk", v)
			SetMigrationHealthy(false, msg)
			return nil, fmt.Errorf("%w: %s", ErrAppliedMigrationMissing, v)
		}
	}

	// 5b. Verify checksums of already applied migrations
	var pendingFiles []string
	for _, fileName := range sqlFiles {
		filePath := filepath.Join(migDir, fileName)
		content, err := os.ReadFile(filePath)
		if err != nil {
			SetMigrationHealthy(false, fmt.Sprintf("failed to read migration file %s", fileName))
			return nil, fmt.Errorf("read migration file %s: %w", fileName, err)
		}

		h := sha256.Sum256(content)
		currentChecksum := hex.EncodeToString(h[:])

		if existingChecksum, ok := applied[fileName]; ok {
			if existingChecksum != "" && existingChecksum != currentChecksum {
				log.Printf("db.RunMigrations: INTEGRITY VIOLATION: checksum mismatch for already-applied migration %s (db: %s, file: %s)", fileName, existingChecksum[:8], currentChecksum[:8])
				SetMigrationHealthy(false, fmt.Sprintf("checksum mismatch for migration %s", fileName))
				return nil, fmt.Errorf("%w for %s", ErrMigrationChecksumMismatch, fileName)
			}
			continue
		}

		pendingFiles = append(pendingFiles, fileName)
	}

	// 6. If AUTO_MIGRATE=false: do not execute migrations; verify schema completeness
	if !autoMigrate {
		if len(pendingFiles) > 0 {
			msg := fmt.Sprintf("manual migration required: %d pending migrations (%s)", len(pendingFiles), strings.Join(pendingFiles, ", "))
			SetMigrationHealthy(false, msg)
			return &MigrationStatus{
				AppliedCount: len(applied),
				TotalCount:   len(sqlFiles),
				LastVersion:  sqlFiles[len(sqlFiles)-1],
				IsHealthy:    false,
				LastError:    msg,
			}, fmt.Errorf("%w: %s", ErrPendingMigrationsFound, msg)
		}

		status := &MigrationStatus{
			AppliedCount: len(applied),
			TotalCount:   len(sqlFiles),
			LastVersion:  sqlFiles[len(sqlFiles)-1],
			IsHealthy:    true,
		}
		SetMigrationHealthy(true, "")
		return status, nil
	}

	// 7. AUTO_MIGRATE=true: execute pending migrations in alphabetical order within transactions
	appliedCount := len(applied)
	for _, fileName := range pendingFiles {
		filePath := filepath.Join(migDir, fileName)
		content, err := os.ReadFile(filePath)
		if err != nil {
			SetMigrationHealthy(false, fmt.Sprintf("failed to read migration file %s", fileName))
			return nil, fmt.Errorf("read migration file %s: %w", fileName, err)
		}

		h := sha256.Sum256(content)
		currentChecksum := hex.EncodeToString(h[:])

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			SetMigrationHealthy(false, fmt.Sprintf("begin tx for migration %s failed", fileName))
			return nil, fmt.Errorf("begin tx for %s: %w", fileName, err)
		}

		execSQL := stripTransactionControl(string(content))
		if _, err := tx.ExecContext(ctx, execSQL); err != nil {
			_ = tx.Rollback()
			SetMigrationHealthy(false, fmt.Sprintf("migration %s execution failed", fileName))
			return nil, fmt.Errorf("%w in %s: %v", ErrMigrationExecutionFailed, fileName, err)
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO schema_migrations (version, applied_at, checksum)
			VALUES ($1, now(), $2)
		`, fileName, currentChecksum)
		if err != nil {
			_ = tx.Rollback()
			SetMigrationHealthy(false, fmt.Sprintf("record schema_migration %s failed", fileName))
			return nil, fmt.Errorf("record schema_migration %s: %w", fileName, err)
		}

		if err := tx.Commit(); err != nil {
			SetMigrationHealthy(false, fmt.Sprintf("commit migration %s failed", fileName))
			return nil, fmt.Errorf("commit migration %s: %w", fileName, err)
		}

		appliedCount++
		log.Printf("db: applied migration %s (%s)", fileName, currentChecksum[:12])
	}

	status := &MigrationStatus{
		AppliedCount: appliedCount,
		TotalCount:   len(sqlFiles),
		LastVersion:  sqlFiles[len(sqlFiles)-1],
		IsHealthy:    true,
	}
	SetMigrationHealthy(true, "")
	return status, nil
}

const migrationAdvisoryLockID int64 = 783219461

// RunMigrationsLocked serializes concurrent RunMigrations calls across processes using a PostgreSQL advisory lock.
func (db *DB) RunMigrationsLocked(ctx context.Context, customDir string, autoMigrate bool) (*MigrationStatus, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", migrationAdvisoryLockID); err != nil {
		return nil, fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", migrationAdvisoryLockID)
	}()

	return db.RunMigrations(ctx, customDir, autoMigrate)
}
