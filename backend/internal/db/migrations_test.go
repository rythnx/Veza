package db_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rythnx/Veza/backend/internal/db"
)

func getTestPGURL(t *testing.T) string {
	t.Helper()
	if u := os.Getenv("DATABASE_URL"); u != "" {
		return u
	}
	t.Skip("DATABASE_URL not set; skipping PostgreSQL migration locking test")
	return ""
}

func createTempTestDB(t *testing.T, adminDB *db.DB, baseURL string) (*db.DB, func()) {
	t.Helper()
	dbName := fmt.Sprintf("veza_mig_lock_%d", time.Now().UnixNano())
	if _, err := adminDB.Exec(fmt.Sprintf("CREATE DATABASE %s", dbName)); err != nil {
		t.Fatalf("create temp database %s: %v", dbName, err)
	}

	// Replace database path cleanly regardless of query parameters.
	idx := 0
	slashCount := 0
	for i, c := range baseURL {
		if c == '/' {
			slashCount++
			if slashCount == 3 {
				idx = i
				break
			}
		}
	}
	qIdx := len(baseURL)
	for i := idx; i < len(baseURL); i++ {
		if baseURL[i] == '?' {
			qIdx = i
			break
		}
	}
	targetURL := baseURL[:idx] + "/" + dbName + baseURL[qIdx:]

	testDB, err := db.Connect(targetURL)
	if err != nil {
		_, _ = adminDB.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %s", dbName))
		t.Fatalf("connect temp database %s: %v", dbName, err)
	}

	cleanup := func() {
		_ = testDB.Close()
		// Terminate lingering backends before dropping
		_, _ = adminDB.Exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()", dbName)
		_, _ = adminDB.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %s", dbName))
	}
	return testDB, cleanup
}

func TestRunMigrationsLocked_ConcurrentStartupsSerializeCleanly(t *testing.T) {
	baseURL := getTestPGURL(t)
	adminDB, err := db.Connect(baseURL)
	if err != nil {
		t.Fatalf("connect admin db: %v", err)
	}
	defer adminDB.Close()

	testDB, cleanup := createTempTestDB(t, adminDB, baseURL)
	defer cleanup()

	// Derive same target URL for separate independent connection pools simulating multi-replica boot.
	var pools []*db.DB
	const runners = 6
	for i := 0; i < runners; i++ {
		p, err := db.Connect(testDBURLFromTestDB(t, baseURL, adminDB, testDB))
		if err != nil {
			t.Fatalf("connect replica pool %d: %v", i, err)
		}
		defer p.Close()
		pools = append(pools, p)
	}

	startGate := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, runners)
	statuses := make(chan *db.MigrationStatus, runners)

	for _, pool := range pools {
		wg.Add(1)
		go func(d *db.DB) {
			defer wg.Done()
			<-startGate
			st, err := d.RunMigrationsLocked(context.Background(), "../../migrations", true)
			if err != nil {
				errs <- err
				return
			}
			statuses <- st
		}(pool)
	}

	close(startGate)
	wg.Wait()
	close(errs)
	close(statuses)

	for err := range errs {
		t.Fatalf("concurrent RunMigrationsLocked failed: %v", err)
	}
	for st := range statuses {
		if !st.IsHealthy || st.AppliedCount != 19 || st.TotalCount != 19 {
			t.Fatalf("unexpected concurrent migration status: %+v", st)
		}
	}

	// Repeat validation run with autoMigrate=false must pass cleanly
	checkStatus, err := testDB.RunMigrationsLocked(context.Background(), "../../migrations", false)
	if err != nil || !checkStatus.IsHealthy || checkStatus.AppliedCount != 19 {
		t.Fatalf("repeat RunMigrationsLocked validation failed: status=%+v err=%v", checkStatus, err)
	}

	// ADV-006: Global migration status preserves counts/version and retains them across health toggles
	globalSt := db.GetMigrationStatus()
	if !globalSt.IsHealthy || globalSt.AppliedCount != 19 || globalSt.TotalCount != 19 || globalSt.LastVersion != "020_performance_and_constraints.sql" {
		t.Fatalf("expected global migration status to preserve metadata, got: %+v", globalSt)
	}
	db.SetMigrationHealthy(false, "degraded-check")
	degradedSt := db.GetMigrationStatus()
	if degradedSt.IsHealthy || degradedSt.LastError != "degraded-check" || degradedSt.AppliedCount != 19 || degradedSt.TotalCount != 19 || degradedSt.LastVersion != "020_performance_and_constraints.sql" {
		t.Fatalf("SetMigrationHealthy must preserve AppliedCount/TotalCount/LastVersion, got: %+v", degradedSt)
	}
	db.SetMigrationHealthy(true, "")
}

func testDBURLFromTestDB(t *testing.T, baseURL string, _ *db.DB, testDB *db.DB) string {
	t.Helper()
	var dbName string
	if err := testDB.QueryRow("SELECT current_database()").Scan(&dbName); err != nil {
		t.Fatalf("query current_database: %v", err)
	}
	idx := 0
	slashCount := 0
	for i, c := range baseURL {
		if c == '/' {
			slashCount++
			if slashCount == 3 {
				idx = i
				break
			}
		}
	}
	qIdx := len(baseURL)
	for i := idx; i < len(baseURL); i++ {
		if baseURL[i] == '?' {
			qIdx = i
			break
		}
	}
	return baseURL[:idx] + "/" + dbName + baseURL[qIdx:]
}

func TestRunMigrationsLocked_SingleConnectionPoolNoDeadlock(t *testing.T) {
	baseURL := getTestPGURL(t)
	adminDB, err := db.Connect(baseURL)
	if err != nil {
		t.Fatalf("connect admin db: %v", err)
	}
	defer adminDB.Close()

	testDB, cleanup := createTempTestDB(t, adminDB, baseURL)
	defer cleanup()

	testDB.SetMaxOpenConns(1)
	testDB.SetMaxIdleConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	status, err := testDB.RunMigrationsLocked(ctx, "../../migrations", true)
	if err != nil {
		t.Fatalf("RunMigrationsLocked with MaxOpenConns=1 failed: %v", err)
	}
	if !status.IsHealthy || status.AppliedCount != 19 {
		t.Fatalf("unexpected status with MaxOpenConns=1: %+v", status)
	}
}

func TestRunMigrationsLocked_LockContentionTimeoutCancellationAndRecovery(t *testing.T) {
	baseURL := getTestPGURL(t)
	adminDB, err := db.Connect(baseURL)
	if err != nil {
		t.Fatalf("connect admin db: %v", err)
	}
	defer adminDB.Close()

	testDB, cleanup := createTempTestDB(t, adminDB, baseURL)
	defer cleanup()

	dbURL := testDBURLFromTestDB(t, baseURL, adminDB, testDB)
	holderPool, err := db.Connect(dbURL)
	if err != nil {
		t.Fatalf("connect holder pool: %v", err)
	}
	defer holderPool.Close()

	holderConn, err := holderPool.Conn(context.Background())
	if err != nil {
		t.Fatalf("holder conn: %v", err)
	}
	lockedByHolder := false
	defer func() {
		if lockedByHolder {
			_, _ = holderConn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", db.MigrationAdvisoryLockID())
		}
		_ = holderConn.Close()
	}()

	var got bool
	if err := holderConn.QueryRowContext(context.Background(), "SELECT pg_try_advisory_lock($1)", db.MigrationAdvisoryLockID()).Scan(&got); err != nil || !got {
		t.Fatalf("holder failed to acquire advisory lock: got=%v err=%v", got, err)
	}
	lockedByHolder = true

	// Contended runner with short timeout must abort cleanly and mark migration health unhealthy.
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer waitCancel()
	_, err = testDB.RunMigrationsLocked(waitCtx, "../../migrations", true)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded while advisory lock held, got: %v", err)
	}
	if st := db.GetMigrationStatus(); st.IsHealthy {
		t.Fatal("expected unhealthy migration status after lock contention timeout")
	}

	// Pre-canceled context must abort immediately.
	canceledCtx, cancelFn := context.WithCancel(context.Background())
	cancelFn()
	_, err = testDB.RunMigrationsLocked(canceledCtx, "../../migrations", true)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-canceled context, got: %v", err)
	}

	// Once holder releases advisory lock, recovery run succeeds and restores health.
	if _, err := holderConn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", db.MigrationAdvisoryLockID()); err != nil {
		t.Fatalf("holder unlock failed: %v", err)
	}
	lockedByHolder = false

	status, err := testDB.RunMigrationsLocked(context.Background(), "../../migrations", true)
	if err != nil || !status.IsHealthy || status.AppliedCount != 19 {
		t.Fatalf("expected successful recovery after lock release, got status=%+v err=%v", status, err)
	}
	if st := db.GetMigrationStatus(); !st.IsHealthy {
		t.Fatal("expected healthy global migration status after recovery")
	}
}

func TestRunMigrationsLocked_FailureReleasesLockAndAllowsRecovery(t *testing.T) {
	baseURL := getTestPGURL(t)
	adminDB, err := db.Connect(baseURL)
	if err != nil {
		t.Fatalf("connect admin db: %v", err)
	}
	defer adminDB.Close()

	testDB, cleanup := createTempTestDB(t, adminDB, baseURL)
	defer cleanup()

	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "001_initial_schema.sql"), []byte("CREATE TABLE t1 (id INT PRIMARY KEY);"), 0644); err != nil {
		t.Fatalf("write 001: %v", err)
	}
	badMig := filepath.Join(tmpDir, "002_broken.sql")
	if err := os.WriteFile(badMig, []byte("CREATE TABLE t2 (id INT); INVALID SQL SYNTAX HERE;"), 0644); err != nil {
		t.Fatalf("write 002: %v", err)
	}

	_, err = testDB.RunMigrationsLocked(context.Background(), tmpDir, true)
	if !errors.Is(err, db.ErrMigrationExecutionFailed) {
		t.Fatalf("expected ErrMigrationExecutionFailed, got: %v", err)
	}
	if db.GetMigrationStatus().IsHealthy {
		t.Fatal("expected unhealthy status after failed migration")
	}

	// Verify advisory lock was released despite failure AND failed tx rolled back t2.
	var lockAcquired bool
	conn, err := testDB.Conn(context.Background())
	if err != nil {
		t.Fatalf("acquire check conn: %v", err)
	}
	if err := conn.QueryRowContext(context.Background(), "SELECT pg_try_advisory_lock($1)", db.MigrationAdvisoryLockID()).Scan(&lockAcquired); err != nil || !lockAcquired {
		_ = conn.Close()
		t.Fatalf("advisory lock was leaked after failed migration! acquired=%v err=%v", lockAcquired, err)
	}
	_, _ = conn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", db.MigrationAdvisoryLockID())
	_ = conn.Close()

	// Fix broken migration 002 and verify recovery succeeds cleanly (001 kept, 002 applied).
	if err := os.WriteFile(badMig, []byte("CREATE TABLE t2 (id INT PRIMARY KEY);"), 0644); err != nil {
		t.Fatalf("rewrite 002: %v", err)
	}
	st, err := testDB.RunMigrationsLocked(context.Background(), tmpDir, true)
	if err != nil || !st.IsHealthy || st.AppliedCount != 2 || st.TotalCount != 2 {
		t.Fatalf("recovery migration failed: status=%+v err=%v", st, err)
	}
}

func TestMigration020_FilesMigrationStatusConstraint(t *testing.T) {
	baseURL := getTestPGURL(t)
	adminDB, err := db.Connect(baseURL)
	if err != nil {
		t.Fatalf("connect admin db: %v", err)
	}
	defer adminDB.Close()

	testDB, cleanup := createTempTestDB(t, adminDB, baseURL)
	defer cleanup()

	st, err := testDB.RunMigrationsLocked(context.Background(), "../../migrations", true)
	if err != nil || !st.IsHealthy {
		t.Fatalf("RunMigrationsLocked failed: status=%+v err=%v", st, err)
	}

	ctx := context.Background()
	var userID string
	if err := testDB.QueryRowContext(ctx, `
		INSERT INTO users (username, email, password_hash)
		VALUES ('mig020_user', 'mig020@veza.test', 'hash')
		RETURNING id::text
	`).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}

	// Default migration_status on new files rows must be 'pending'.
	var defaultStatus string
	if err := testDB.QueryRowContext(ctx, `
		INSERT INTO files (owner_id, original_name, mime_type, size_bytes)
		VALUES ($1, 'pending.bin', 'application/octet-stream', 10)
		RETURNING migration_status
	`, userID).Scan(&defaultStatus); err != nil {
		t.Fatalf("insert file with default migration_status: %v", err)
	}
	if defaultStatus != "pending" {
		t.Fatalf("expected default migration_status 'pending', got %q", defaultStatus)
	}

	// chk_files_migration_status must reject invalid status values.
	if _, err := testDB.ExecContext(ctx, `
		INSERT INTO files (owner_id, original_name, mime_type, size_bytes, migration_status)
		VALUES ($1, 'invalid.bin', 'application/octet-stream', 10, 'invalid_status')
	`, userID); err == nil {
		t.Fatal("expected CHECK constraint failure for invalid migration_status, got nil")
	}
}
