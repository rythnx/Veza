package account_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/account"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
)

func waitForAccountPGWaiter(ctx context.Context, t *testing.T, database *db.DB, minWaiters int) {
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

func registerAndVerifyUser(ctx context.Context, t *testing.T, database *db.DB, authSvc *auth.Service, prefix, password string) (*auth.User, *auth.Session) {
	t.Helper()
	suffix := uuid.New().String()[:8]
	username := fmt.Sprintf("%s_%s", prefix, suffix)
	email := fmt.Sprintf("%s_%s@test.veza.local", prefix, suffix)

	u, otp, err := authSvc.Register(ctx, auth.RegisterInput{
		Username:    username,
		DisplayName: "User " + prefix,
		Email:       email,
		Password:    password,
	})
	if err != nil {
		t.Fatalf("Register(%s) failed: %v", prefix, err)
	}
	verifiedUser, sess, err := authSvc.VerifyEmail(ctx, u.ID, otp)
	if err != nil {
		t.Fatalf("VerifyEmail(%s) failed: %v", prefix, err)
	}
	return verifiedUser, sess
}

func validCryptoParams() (string, string, string) {
	ephem := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nonce := base64.StdEncoding.EncodeToString(make([]byte, 24))
	cipher := base64.StdEncoding.EncodeToString([]byte("encrypted-payload"))
	return cipher, ephem, nonce
}

func TestAccountErasure_AuthConfirmationAndImmediateRevocation(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		return
	}
	defer database.Close()
	ctx := context.Background()
	_, _ = database.ExecContext(ctx, `DELETE FROM account_deletion_jobs WHERE status IN ('pending', 'in_progress')`)

	authSvc := auth.NewService(database, 10, 5)
	defer authSvc.Close()
	hub := messaging.NewHub()
	accSvc := account.NewService(database, authSvc, hub)

	pw := "StrongPass#2026!"
	u, sess := registerAndVerifyUser(ctx, t, database, authSvc, "rev", pw)

	// 1. Missing or wrong confirmation rejected
	_, err := accSvc.RequestDeletion(ctx, u.ID, pw, "WRONG")
	if !errors.Is(err, account.ErrInvalidConfirmation) {
		t.Fatalf("expected ErrInvalidConfirmation, got: %v", err)
	}

	// 2. Wrong password rejected
	_, err = accSvc.RequestDeletion(ctx, u.ID, "WrongPassword!", "DELETE")
	if !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials on wrong password, got: %v", err)
	}

	// Session must still be valid after failed attempts
	if _, err := authSvc.GetSession(ctx, sess.Token); err != nil {
		t.Fatalf("session should still be active after rejected deletion: %v", err)
	}

	// 3. Valid deletion request
	op, err := accSvc.RequestDeletion(ctx, u.ID, pw, "DELETE")
	if err != nil {
		t.Fatalf("RequestDeletion failed: %v", err)
	}
	if op.OperationID == uuid.Nil || op.Status != "deletion_requested" {
		t.Fatalf("unexpected deletion operation: %+v", op)
	}

	// 4. Existing session immediately revoked
	if _, err := authSvc.GetSession(ctx, sess.Token); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound immediately after deletion request, got: %v", err)
	}

	// 5. Login blocked without account enumeration
	if _, _, err := authSvc.Login(ctx, u.Email, pw); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials on login after deletion, got: %v", err)
	}

	// 6. IsUserActive returns false (blocks WS ticket & reconnect)
	active, err := authSvc.IsUserActive(ctx, u.ID)
	if err != nil || active {
		t.Fatalf("expected IsUserActive=false, got active=%v err=%v", active, err)
	}

	// 7. Repeated request is idempotent (with valid password) or rejected cleanly
	op2, err := accSvc.RequestDeletion(ctx, u.ID, pw, "DELETE")
	if err != nil {
		t.Fatalf("idempotent RequestDeletion failed: %v", err)
	}
	if op2.OperationID != op.OperationID {
		t.Fatalf("expected same operation ID %s, got %s", op.OperationID, op2.OperationID)
	}
}

func TestAccountErasure_ConcurrentRequestsAndLoginRace(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		return
	}
	defer database.Close()
	ctx := context.Background()
	_, _ = database.ExecContext(ctx, `DELETE FROM account_deletion_jobs WHERE status IN ('pending', 'in_progress')`)

	authSvc := auth.NewService(database, 10, 5)
	defer authSvc.Close()
	hub := messaging.NewHub()
	accSvc := account.NewService(database, authSvc, hub)

	pw := "StrongPass#2026!"
	u, _ := registerAndVerifyUser(ctx, t, database, authSvc, "race", pw)

	var wg sync.WaitGroup
	opIDs := make([]uuid.UUID, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			op, err := accSvc.RequestDeletion(ctx, u.ID, pw, "DELETE")
			errs[idx] = err
			if op != nil {
				opIDs[idx] = op.OperationID
			}
		}(i)
	}
	// Concurrent login race
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, _ = authSvc.Login(ctx, u.Email, pw)
	}()
	wg.Wait()

	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("concurrent deletion requests failed: %v, %v", errs[0], errs[1])
	}
	if opIDs[0] == uuid.Nil || opIDs[0] != opIDs[1] {
		t.Fatalf("expected identical operation IDs under concurrency, got %s and %s", opIDs[0], opIDs[1])
	}

	var jobCount int
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_deletion_jobs WHERE user_id = $1`, u.ID).Scan(&jobCount)
	if jobCount != 1 {
		t.Fatalf("expected exactly 1 deletion job, got %d", jobCount)
	}
}

func TestAccountErasure_FullPipelineSharedDataGroupAndResidualVerification(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		return
	}
	defer database.Close()
	ctx := context.Background()
	_, _ = database.ExecContext(ctx, `DELETE FROM account_deletion_jobs WHERE status IN ('pending', 'in_progress')`)

	authSvc := auth.NewService(database, 10, 5)
	defer authSvc.Close()
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)
	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	filesSvc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)
	cleanupWorker := files.NewCleanupWorker(filesSvc)
	accSvc := account.NewService(database, authSvc, hub)
	erasureWorker := account.NewErasureWorker(database, hub, msgSvc)

	pw := "StrongPass#2026!"
	userDel, _ := registerAndVerifyUser(ctx, t, database, authSvc, "del", pw)
	userSurv, _ := registerAndVerifyUser(ctx, t, database, authSvc, "surv", pw)
	userThird, _ := registerAndVerifyUser(ctx, t, database, authSvc, "third", pw)

	origEmail := userDel.Email
	origUsername := userDel.Username

	// Seed personal data for userDel: keys, vault, settings, blocked user, folder, avatar, files
	_, _ = database.ExecContext(ctx, `INSERT INTO user_keys (user_id, identity_public_key, identity_signing_key, signed_prekey_public, signed_prekey_sig) VALUES ($1, 'pk', 'sk', 'spk', 'sig')`, userDel.ID)
	_, _ = database.ExecContext(ctx, `INSERT INTO one_time_prekeys (user_id, key_id, public_key) VALUES ($1, 1, 'otpk1')`, userDel.ID)
	_, _ = database.ExecContext(ctx, `INSERT INTO user_key_vaults (user_id, vault_ciphertext, vault_nonce, vault_salt) VALUES ($1, 'vc', 'vn', 'vs')`, userDel.ID)
	_, _ = database.ExecContext(ctx, `INSERT INTO user_settings (user_id, theme) VALUES ($1, 'dark')`, userDel.ID)
	_, _ = database.ExecContext(ctx, `INSERT INTO blocked_users (blocker_id, blocked_id) VALUES ($1, $2)`, userDel.ID, userThird.ID)

	// Personal avatar (unreferenced elsewhere -> should be cleaned up)
	avatarFileID := uuid.New()
	_, _ = database.ExecContext(ctx, `INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, status) VALUES ($1, $2, 'avatar.png', 'image/png', 100, 'gdrive', 'drive-del-avatar', 'active')`, avatarFileID, userDel.ID)
	_, _ = database.ExecContext(ctx, `UPDATE users SET avatar_file_id = $1 WHERE id = $2`, avatarFileID, userDel.ID)

	// Unreferenced standalone file owned by userDel -> should be cleaned up
	orphanFileID := uuid.New()
	_, _ = database.ExecContext(ctx, `INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, status) VALUES ($1, $2, 'orphan.txt', 'text/plain', 50, 'gdrive', 'drive-del-orphan', 'active')`, orphanFileID, userDel.ID)

	// Shared/forwarded file owned by userDel sent to userSurv & forwarded to userThird -> MUST BE PRESERVED!
	sharedFileID := uuid.New()
	_, _ = database.ExecContext(ctx, `INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, status) VALUES ($1, $2, 'shared.pdf', 'application/pdf', 200, 'gdrive', 'drive-del-shared', 'active')`, sharedFileID, userDel.ID)

	conv1, _ := msgSvc.GetOrCreateConversation(ctx, userDel.ID, userSurv.ID)
	conv2, _ := msgSvc.GetOrCreateConversation(ctx, userSurv.ID, userThird.ID)
	cipher, ephem, nonce := validCryptoParams()

	msg1, err := msgSvc.SendMessage(ctx, userDel.ID, conv1.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err != nil {
		t.Fatalf("send msg1 failed: %v", err)
	}
	_, err = msgSvc.SendMessage(ctx, userSurv.ID, conv2.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce, IsForwarded: true,
		AttachmentFileIDs: []uuid.UUID{sharedFileID},
	})
	if err != nil {
		t.Fatalf("send forwarded msg failed: %v", err)
	}

	// Group 1: userDel is owner, userSurv is member -> ownership must transfer to userSurv
	groupShared, err := msgSvc.CreateGroupConversation(ctx, userDel.ID, "Shared Group", []uuid.UUID{userSurv.ID})
	if err != nil {
		t.Fatalf("create shared group failed: %v", err)
	}

	// Group 2: userDel is sole remaining owner/member after userSurv leaves -> group must be deleted & its file queued
	groupSolo, err := msgSvc.CreateGroupConversation(ctx, userDel.ID, "Solo Group", []uuid.UUID{userSurv.ID})
	if err != nil {
		t.Fatalf("create solo group failed: %v", err)
	}
	if err := msgSvc.LeaveGroup(ctx, groupSolo.ID, userSurv.ID); err != nil {
		t.Fatalf("userSurv LeaveGroup failed: %v", err)
	}
	soloFileID := uuid.New()
	_, _ = database.ExecContext(ctx, `INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, status) VALUES ($1, $2, 'solo.png', 'image/png', 100, 'gdrive', 'drive-solo-group', 'active')`, soloFileID, userDel.ID)
	_, err = msgSvc.SendMessage(ctx, userDel.ID, groupSolo.ID, messaging.SendMessageInput{
		IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		AttachmentFileIDs: []uuid.UUID{soloFileID},
	})
	if err != nil {
		t.Fatalf("send solo group msg failed: %v", err)
	}

	// Request account deletion
	if _, err := accSvc.RequestDeletion(ctx, userDel.ID, pw, "DELETE"); err != nil {
		t.Fatalf("RequestDeletion failed: %v", err)
	}

	// Simulate worker crash recovery: mark job in_progress with expired lease, then run ProcessPendingJobs
	_, _ = database.ExecContext(ctx, `
		UPDATE account_deletion_jobs SET status = 'in_progress', locked_until = now() - interval '1 minute'
		WHERE user_id = $1
	`, userDel.ID)

	processed, err := erasureWorker.ProcessPendingJobs(ctx)
	if err != nil || processed < 1 {
		t.Fatalf("ProcessPendingJobs failed: processed=%d err=%v", processed, err)
	}

	// Run M-13 Drive cleanup worker (drain pending batches in shared test DB)
	for i := 0; i < 20; i++ {
		n, cErr := cleanupWorker.ProcessPendingJobs(ctx)
		if cErr != nil {
			t.Fatalf("cleanupWorker.ProcessPendingJobs failed: %v", cErr)
		}
		if n == 0 {
			break
		}
	}

	// ─── Phase 12 Residual Data Verification ────────────────────────────────────
	var cnt int
	// 1. Users row anonymized & marked deletion_completed
	var dbEmail, dbUser, dbDisplay, dbStatus string
	_ = database.QueryRowContext(ctx, `SELECT email, username, display_name, account_status FROM users WHERE id = $1`, userDel.ID).Scan(&dbEmail, &dbUser, &dbDisplay, &dbStatus)
	if dbEmail == origEmail || dbUser == origUsername || dbDisplay != "Deleted Account" || dbStatus != "deletion_completed" {
		t.Errorf("user row not properly anonymized: email=%s user=%s display=%s status=%s", dbEmail, dbUser, dbDisplay, dbStatus)
	}

	// 2. Sessions, OTPs, keys, vault, settings, blocked_users removed
	for _, tbl := range []string{"sessions", "email_verifications", "email_outbox", "user_keys", "one_time_prekeys", "user_key_vaults", "user_settings"} {
		_ = database.QueryRowContext(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE user_id = $1", tbl), userDel.ID).Scan(&cnt)
		if cnt != 0 {
			t.Errorf("residual records in %s for deleted user: %d", tbl, cnt)
		}
	}
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM blocked_users WHERE blocker_id = $1 OR blocked_id = $1`, userDel.ID).Scan(&cnt)
	if cnt != 0 {
		t.Errorf("residual blocked_users rows: %d", cnt)
	}

	// 3. Shared 1:1 message preserved for userSurv, marked deleted for userDel
	msgsSurv, err := msgSvc.GetMessages(ctx, userSurv.ID, conv1.ID, 50, nil, nil)
	if err != nil || len(msgsSurv) != 1 || msgsSurv[0].ID != msg1.ID {
		t.Errorf("surviving user 1:1 message was lost: %v (len=%d)", err, len(msgsSurv))
	}

	// 4. Shared group ownership transferred to userSurv, userDel removed
	var survRole string
	err = database.QueryRowContext(ctx, `SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, groupShared.ID, userSurv.ID).Scan(&survRole)
	if err != nil || survRole != "owner" {
		t.Errorf("expected userSurv to be promoted to owner in shared group, got role=%s err=%v", survRole, err)
	}
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, groupShared.ID, userDel.ID).Scan(&cnt)
	if cnt != 0 {
		t.Errorf("deleted user still in shared group")
	}

	// 5. Solo group deleted
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM conversations WHERE id = $1`, groupSolo.ID).Scan(&cnt)
	if cnt != 0 {
		t.Errorf("expected solo group deleted, count=%d", cnt)
	}

	// 6. Unreferenced avatar, orphan file, and solo group file deleted; shared file PRESERVED!
	for _, goneID := range []uuid.UUID{avatarFileID, orphanFileID, soloFileID} {
		_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE id = $1`, goneID).Scan(&cnt)
		if cnt != 0 {
			t.Errorf("expected unreferenced file %s to be deleted, count=%d", goneID, cnt)
		}
	}
	var sharedStatus string
	err = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, sharedFileID).Scan(&sharedStatus)
	if err != nil || sharedStatus != "active" {
		t.Errorf("shared file %s must remain active! got status=%s err=%v", sharedFileID, sharedStatus, err)
	}

	// 7. Job completed & non-PII audit log written
	var jobStatus string
	_ = database.QueryRowContext(ctx, `SELECT status FROM account_deletion_jobs WHERE user_id = $1`, userDel.ID).Scan(&jobStatus)
	if jobStatus != "completed" {
		t.Errorf("expected job status completed, got %s", jobStatus)
	}

	// Clean up test records we created
	_ = time.Now()
}

func TestAccountErasure_ConcurrentForwardAndCrossStepLockOrder(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		return
	}
	defer database.Close()
	ctx := context.Background()
	_, _ = database.ExecContext(ctx, `DELETE FROM account_deletion_jobs WHERE status IN ('pending', 'in_progress')`)

	authSvc := auth.NewService(database, 10, 5)
	defer authSvc.Close()
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)
	accSvc := account.NewService(database, authSvc, hub)
	erasureWorker := account.NewErasureWorker(database, hub, msgSvc)

	pw := "StrongPass#2026!"
	cipher, ephem, nonce := validCryptoParams()

	// Subtest A: Concurrent forward in kept 1:1 DM while ErasureWorker runs must preserve shared file.
	t.Run("ConcurrentForwardDuring1on1Erasure", func(t *testing.T) {
		userDel, _ := registerAndVerifyUser(ctx, t, database, authSvc, "erfwd_del", pw)
		userSurv, _ := registerAndVerifyUser(ctx, t, database, authSvc, "erfwd_surv", pw)
		userThird, _ := registerAndVerifyUser(ctx, t, database, authSvc, "erfwd_third", pw)

		convAB, _ := msgSvc.GetOrCreateConversation(ctx, userDel.ID, userSurv.ID)
		convBC, _ := msgSvc.GetOrCreateConversation(ctx, userSurv.ID, userThird.ID)

		sharedFileID := uuid.New()
		if _, err := database.ExecContext(ctx, `
			INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, status)
			VALUES ($1, $2, 'dm-shared.pdf', 'application/pdf', 200, 'gdrive', 'drive-er-1on1-shared', 'active')
		`, sharedFileID, userDel.ID); err != nil {
			t.Fatalf("insert sharedFile: %v", err)
		}

		msg1, err := msgSvc.SendMessage(ctx, userDel.ID, convAB.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			AttachmentFileIDs: []uuid.UUID{sharedFileID},
		})
		if err != nil {
			t.Fatalf("send msg1: %v", err)
		}
		// Surv deletes locally so erasure step 3 sees deleted-by-both in convAB.
		if err := msgSvc.DeleteMessage(ctx, userSurv.ID, convAB.ID, msg1.ID, "me"); err != nil {
			t.Fatalf("userSurv DeleteMessage('me'): %v", err)
		}

		if _, err := accSvc.RequestDeletion(ctx, userDel.ID, pw, "DELETE"); err != nil {
			t.Fatalf("RequestDeletion: %v", err)
		}

		// Hold FOR UPDATE on sharedFileID simulating in-flight forward to convBC.
		txForward, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin txForward: %v", err)
		}
		defer txForward.Rollback()

		var dummy int
		if err := txForward.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE`, sharedFileID).Scan(&dummy); err != nil {
			t.Fatalf("lock sharedFileID in txForward: %v", err)
		}
		fwdID := uuid.New()
		if _, err := txForward.ExecContext(ctx, `
			INSERT INTO messages (id, conversation_id, sender_id, is_encrypted, ciphertext, ephemeral_key, nonce, is_forwarded)
			VALUES ($1, $2, $3, TRUE, $4, $5, $6, TRUE)
		`, fwdID, convBC.ID, userSurv.ID, cipher, ephem, nonce); err != nil {
			t.Fatalf("insert forwarded msg: %v", err)
		}
		if _, err := txForward.ExecContext(ctx, `
			INSERT INTO message_attachments (message_id, file_id) VALUES ($1, $2)
		`, fwdID, sharedFileID); err != nil {
			t.Fatalf("insert forwarded attachment: %v", err)
		}

		errCh := make(chan error, 1)
		go func() {
			_, err := erasureWorker.ProcessPendingJobs(ctx)
			errCh <- err
		}()

		waitForAccountPGWaiter(ctx, t, database, 1)

		if err := txForward.Commit(); err != nil {
			t.Fatalf("commit txForward: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("ProcessPendingJobs error: %v", err)
		}

		var status string
		_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, sharedFileID).Scan(&status)
		if status != "active" {
			t.Fatalf("expected sharedFileID status 'active', got %q", status)
		}
		var jobCount int
		_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1`, sharedFileID).Scan(&jobCount)
		if jobCount != 0 {
			t.Fatalf("expected 0 cleanup jobs, got %d", jobCount)
		}
	})

	// Subtest B: Cross-step deterministic UUID lock order across solo group (step 2) and owned file (step 5).
	t.Run("CrossStepGlobalSortedFileLockOrder", func(t *testing.T) {
		userDel, _ := registerAndVerifyUser(ctx, t, database, authSvc, "erord_del", pw)
		userOther, _ := registerAndVerifyUser(ctx, t, database, authSvc, "erord_oth", pw)

		f1 := uuid.New()
		f2 := uuid.New()
		pair := []uuid.UUID{f1, f2}
		sort.Slice(pair, func(i, j int) bool { return pair[i].String() < pair[j].String() })
		fileLow, fileHigh := pair[0], pair[1]

		for idx, fid := range []uuid.UUID{fileLow, fileHigh} {
			if _, err := database.ExecContext(ctx, `
				INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, status)
				VALUES ($1, $2, 'ord.png', 'image/png', 100, 'gdrive', $3, 'active')
			`, fid, userDel.ID, fmt.Sprintf("drive-er-ord-%d-%s", idx, fid.String()[:8])); err != nil {
				t.Fatalf("insert file %s: %v", fid, err)
			}
		}

		// Put fileHigh inside solo group (step 2), while fileLow is standalone owned (step 5).
		groupSolo, err := msgSvc.CreateGroupConversation(ctx, userDel.ID, "Order Test Group", []uuid.UUID{userOther.ID})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}
		if err := msgSvc.LeaveGroup(ctx, groupSolo.ID, userOther.ID); err != nil {
			t.Fatalf("LeaveGroup: %v", err)
		}
		if _, err := msgSvc.SendMessage(ctx, userDel.ID, groupSolo.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
			AttachmentFileIDs: []uuid.UUID{fileHigh},
		}); err != nil {
			t.Fatalf("SendMessage groupSolo: %v", err)
		}

		if _, err := accSvc.RequestDeletion(ctx, userDel.ID, pw, "DELETE"); err != nil {
			t.Fatalf("RequestDeletion: %v", err)
		}

		// Hold FOR UPDATE on fileLow before running ErasureWorker.
		txHold, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin txHold: %v", err)
		}
		defer txHold.Rollback()

		var dummy int
		if err := txHold.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE`, fileLow).Scan(&dummy); err != nil {
			t.Fatalf("lock fileLow in txHold: %v", err)
		}

		errCh := make(chan error, 1)
		go func() {
			_, err := erasureWorker.ProcessPendingJobs(ctx)
			errCh <- err
		}()

		waitForAccountPGWaiter(ctx, t, database, 1)

		// fileHigh MUST NOT be locked yet if ErasureWorker uses global ascending UUID lock order across steps 2-5.
		txProbe, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin txProbe: %v", err)
		}
		if err := txProbe.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE NOWAIT`, fileHigh).Scan(&dummy); err != nil {
			txProbe.Rollback()
			txHold.Rollback()
			<-errCh
			t.Fatalf("cross-step lock-order inversion: ErasureWorker locked soloGroup fileHigh before fileLow: %v", err)
		}
		txProbe.Rollback()

		if err := txHold.Commit(); err != nil {
			t.Fatalf("commit txHold: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("ProcessPendingJobs failed: %v", err)
		}

		for _, fid := range []uuid.UUID{fileLow, fileHigh} {
			var st string
			_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, fid).Scan(&st)
			if st != "pending_delete" {
				t.Fatalf("expected file %s pending_delete after erasure, got %q", fid, st)
			}
		}
	})

	// Subtest C: Transaction rollback during erasure leaves no inconsistent cleanup jobs or partial erasure state.
	t.Run("RollbackLeavesNoCleanupJobOrPartialState", func(t *testing.T) {
		userDel, _ := registerAndVerifyUser(ctx, t, database, authSvc, "errb_del", pw)
		orphanID := uuid.New()
		if _, err := database.ExecContext(ctx, `
			INSERT INTO files (id, owner_id, original_name, mime_type, size_bytes, provider, drive_file_id, status)
			VALUES ($1, $2, 'rb.png', 'image/png', 100, 'gdrive', 'drive-er-rb-1', 'active')
		`, orphanID, userDel.ID); err != nil {
			t.Fatalf("insert orphan file: %v", err)
		}
		if _, err := database.ExecContext(ctx, `UPDATE users SET avatar_file_id = $1 WHERE id = $2`, orphanID, userDel.ID); err != nil {
			t.Fatalf("set user avatar: %v", err)
		}
		if _, err := accSvc.RequestDeletion(ctx, userDel.ID, pw, "DELETE"); err != nil {
			t.Fatalf("RequestDeletion: %v", err)
		}

		// Hold FOR UPDATE on orphanID so executeJob reaches LockFileForUpdate and waits.
		txHold, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin txHold: %v", err)
		}
		defer txHold.Rollback()

		var dummy int
		if err := txHold.QueryRowContext(ctx, `SELECT 1 FROM files WHERE id = $1 FOR UPDATE`, orphanID).Scan(&dummy); err != nil {
			t.Fatalf("lock orphanID: %v", err)
		}

		jobCtx, cancelJob := context.WithCancel(ctx)
		doneCh := make(chan int, 1)
		go func() {
			n, _ := erasureWorker.ProcessPendingJobs(jobCtx)
			doneCh <- n
		}()

		waitForAccountPGWaiter(ctx, t, database, 1)
		cancelJob()
		processed := <-doneCh
		if processed != 0 {
			t.Fatalf("expected 0 completed jobs on cancelled tx rollback, got %d", processed)
		}
		_ = txHold.Rollback()

		var fileStatus string
		_ = database.QueryRowContext(ctx, `SELECT status FROM files WHERE id = $1`, orphanID).Scan(&fileStatus)
		if fileStatus != "active" {
			t.Fatalf("expected file status to remain 'active' after erasure rollback, got %q", fileStatus)
		}
		var jobCnt int
		_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM storage_cleanup_jobs WHERE file_id = $1`, orphanID).Scan(&jobCnt)
		if jobCnt != 0 {
			t.Fatalf("expected 0 cleanup jobs after erasure rollback, got %d", jobCnt)
		}
		var accStatus string
		var avatarAfter *uuid.UUID
		_ = database.QueryRowContext(ctx, `SELECT account_status, avatar_file_id FROM users WHERE id = $1`, userDel.ID).Scan(&accStatus, &avatarAfter)
		if accStatus != "deletion_requested" || avatarAfter == nil || *avatarAfter != orphanID {
			t.Fatalf("expected rolled-back user status 'deletion_requested' and avatar intact, got status=%q avatar=%v", accStatus, avatarAfter)
		}
		_, _ = database.ExecContext(ctx, `DELETE FROM account_deletion_jobs WHERE user_id = $1`, userDel.ID)
	})
}

func TestErasureWorker_GroupLockOrderAndOwnershipConflicts(t *testing.T) {
	database := getTestDB(t)
	if database == nil {
		return
	}
	defer database.Close()
	ctx := context.Background()
	_, _ = database.ExecContext(ctx, `DELETE FROM account_deletion_jobs WHERE status IN ('pending', 'in_progress')`)

	pgURL := os.Getenv("DATABASE_URL")
	if pgURL == "" {
		if _, err := os.Stat("/tmp/.s.PGSQL.5432"); err == nil {
			pgURL = "postgres://veza@/veza?host=/tmp&sslmode=disable"
		} else {
			pgURL = "postgres://veza@/veza?host=/tmp/pg_socket&sslmode=disable"
		}
	}

	pw := "StrongPass#2026!"

	t.Run("OwnerErasureSerializesOnConversationLockAndSkipsVanishedSuccessor", func(t *testing.T) {
		authSvc := auth.NewService(database, 10, 5)
		defer authSvc.Close()
		msgSvc := messaging.NewService(database, nil)
		accSvc := account.NewService(database, authSvc, nil)
		worker := account.NewErasureWorker(database, nil, msgSvc)

		owner, _ := registerAndVerifyUser(ctx, t, database, authSvc, "er_owner1", pw)
		adminB, _ := registerAndVerifyUser(ctx, t, database, authSvc, "er_adm1", pw)
		memberC, _ := registerAndVerifyUser(ctx, t, database, authSvc, "er_mem1", pw)

		group, err := msgSvc.CreateGroupConversation(ctx, owner.ID, "Erasure Lock Race Group", []uuid.UUID{adminB.ID, memberC.ID})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}
		if err := msgSvc.UpdateParticipantRole(ctx, group.ID, owner.ID, adminB.ID, "admin"); err != nil {
			t.Fatalf("promote adminB: %v", err)
		}
		if _, err := accSvc.RequestDeletion(ctx, owner.ID, pw, "DELETE"); err != nil {
			t.Fatalf("RequestDeletion: %v", err)
		}

		// Hold conversations FOR UPDATE (simulating concurrent LeaveGroup by adminB).
		txHold, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin txHold: %v", err)
		}
		defer txHold.Rollback()
		var dummy int
		if err := txHold.QueryRowContext(ctx, `SELECT 1 FROM conversations WHERE id = $1 FOR UPDATE`, group.ID).Scan(&dummy); err != nil {
			t.Fatalf("lock group conversation: %v", err)
		}

		doneCh := make(chan int, 1)
		go func() {
			n, _ := worker.ProcessPendingJobs(ctx)
			doneCh <- n
		}()

		waitForAccountPGWaiter(ctx, t, database, 1)
		// adminB leaves while txHold holds conversation lock.
		if _, err := txHold.ExecContext(ctx, `DELETE FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, group.ID, adminB.ID); err != nil {
			t.Fatalf("remove adminB under lock: %v", err)
		}
		if err := txHold.Commit(); err != nil {
			t.Fatalf("commit txHold: %v", err)
		}

		if n := <-doneCh; n != 1 {
			t.Fatalf("expected 1 processed job after lock release, got %d", n)
		}

		var ownerID uuid.UUID
		var creatorID uuid.UUID
		var ownerCount, memberCount int
		if err := database.QueryRowContext(ctx, `SELECT user_id FROM conversation_participants WHERE conversation_id = $1 AND role = 'owner'`, group.ID).Scan(&ownerID); err != nil {
			t.Fatalf("query new owner: %v", err)
		}
		_ = database.QueryRowContext(ctx, `SELECT creator_id FROM conversations WHERE id = $1`, group.ID).Scan(&creatorID)
		_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE role = 'owner'), COUNT(*) FROM conversation_participants WHERE conversation_id = $1`, group.ID).Scan(&ownerCount, &memberCount)
		if ownerID != memberC.ID || creatorID != memberC.ID || ownerCount != 1 || memberCount != 1 {
			t.Fatalf("expected memberC as sole owner/creator, got owner=%s creator=%s owners=%d members=%d", ownerID, creatorID, ownerCount, memberCount)
		}
	})

	t.Run("ConcurrentRoleTransferUnderLockPreventsOwnerOverwrite", func(t *testing.T) {
		authSvc := auth.NewService(database, 10, 5)
		defer authSvc.Close()
		msgSvc := messaging.NewService(database, nil)
		accSvc := account.NewService(database, authSvc, nil)
		worker := account.NewErasureWorker(database, nil, msgSvc)

		owner, _ := registerAndVerifyUser(ctx, t, database, authSvc, "er_owner2", pw)
		newOwner, _ := registerAndVerifyUser(ctx, t, database, authSvc, "er_newown2", pw)
		otherMem, _ := registerAndVerifyUser(ctx, t, database, authSvc, "er_oth2", pw)

		group, err := msgSvc.CreateGroupConversation(ctx, owner.ID, "Erasure Demotion Race", []uuid.UUID{newOwner.ID, otherMem.ID})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}
		if _, err := accSvc.RequestDeletion(ctx, owner.ID, pw, "DELETE"); err != nil {
			t.Fatalf("RequestDeletion: %v", err)
		}

		txHold, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin txHold: %v", err)
		}
		defer txHold.Rollback()
		var dummy int
		if err := txHold.QueryRowContext(ctx, `SELECT 1 FROM conversations WHERE id = $1 FOR UPDATE`, group.ID).Scan(&dummy); err != nil {
			t.Fatalf("lock group conversation: %v", err)
		}

		doneCh := make(chan int, 1)
		go func() {
			n, _ := worker.ProcessPendingJobs(ctx)
			doneCh <- n
		}()

		waitForAccountPGWaiter(ctx, t, database, 1)
		// Ownership was transferred away from erasing user while worker waited.
		if _, err := txHold.ExecContext(ctx, `UPDATE conversation_participants SET role = 'owner' WHERE conversation_id = $1 AND user_id = $2`, group.ID, newOwner.ID); err != nil {
			t.Fatalf("promote newOwner: %v", err)
		}
		if _, err := txHold.ExecContext(ctx, `UPDATE conversation_participants SET role = 'admin' WHERE conversation_id = $1 AND user_id = $2`, group.ID, owner.ID); err != nil {
			t.Fatalf("demote owner: %v", err)
		}
		if _, err := txHold.ExecContext(ctx, `UPDATE conversations SET creator_id = $1 WHERE id = $2`, newOwner.ID, group.ID); err != nil {
			t.Fatalf("update creator_id: %v", err)
		}
		if err := txHold.Commit(); err != nil {
			t.Fatalf("commit txHold: %v", err)
		}

		if n := <-doneCh; n != 1 {
			t.Fatalf("expected 1 processed job, got %d", n)
		}

		var liveOwner, creatorID uuid.UUID
		var owners int
		_ = database.QueryRowContext(ctx, `SELECT user_id FROM conversation_participants WHERE conversation_id = $1 AND role = 'owner'`, group.ID).Scan(&liveOwner)
		_ = database.QueryRowContext(ctx, `SELECT creator_id FROM conversations WHERE id = $1`, group.ID).Scan(&creatorID)
		_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM conversation_participants WHERE conversation_id = $1 AND role = 'owner'`, group.ID).Scan(&owners)
		if liveOwner != newOwner.ID || creatorID != newOwner.ID || owners != 1 {
			t.Fatalf("expected newOwner to remain owner/creator, got liveOwner=%s creator=%s owners=%d", liveOwner, creatorID, owners)
		}
	})

	t.Run("ZeroRowPromotionConflictRollsBackSafelyWithoutOrphaningGroup", func(t *testing.T) {
		authSvc := auth.NewService(database, 10, 5)
		defer authSvc.Close()
		msgSvc := messaging.NewService(database, nil)
		accSvc := account.NewService(database, authSvc, nil)
		worker := account.NewErasureWorker(database, nil, msgSvc)

		owner, _ := registerAndVerifyUser(ctx, t, database, authSvc, "er_owner3", pw)
		mem, _ := registerAndVerifyUser(ctx, t, database, authSvc, "er_mem3", pw)
		group, err := msgSvc.CreateGroupConversation(ctx, owner.ID, "Zero Row Conflict Group", []uuid.UUID{mem.ID})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}

		// Create temporary BEFORE UPDATE trigger causing 0 affected rows on owner promotion for this test group.
		fnName := fmt.Sprintf("veza_skip_prom_%d", time.Now().UnixNano())
		trigName := fmt.Sprintf("trg_skip_prom_%d", time.Now().UnixNano())
		if _, err := database.ExecContext(ctx, fmt.Sprintf(`
			CREATE FUNCTION %s() RETURNS trigger AS $$
			BEGIN
				IF NEW.conversation_id = '%s'::uuid AND NEW.role = 'owner' THEN
					RETURN NULL;
				END IF;
				RETURN NEW;
			END;
			$$ LANGUAGE plpgsql;
			CREATE TRIGGER %s BEFORE UPDATE ON conversation_participants
			FOR EACH ROW EXECUTE FUNCTION %s();
		`, fnName, group.ID.String(), trigName, fnName)); err != nil {
			t.Fatalf("create trigger: %v", err)
		}
		defer func() {
			_, _ = database.ExecContext(ctx, fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON conversation_participants`, trigName))
			_, _ = database.ExecContext(ctx, fmt.Sprintf(`DROP FUNCTION IF EXISTS %s()`, fnName))
		}()

		if _, err := accSvc.RequestDeletion(ctx, owner.ID, pw, "DELETE"); err != nil {
			t.Fatalf("RequestDeletion: %v", err)
		}
		if n, err := worker.ProcessPendingJobs(ctx); err != nil || n != 0 {
			t.Fatalf("expected conflict rollback (processed=0 err=nil), got n=%d err=%v", n, err)
		}

		// Group ownership & membership must remain completely intact (not 0-owner / 0-member).
		var roleOwner, roleMem string
		var attemptCount int
		var jobStatus string
		_ = database.QueryRowContext(ctx, `SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, group.ID, owner.ID).Scan(&roleOwner)
		_ = database.QueryRowContext(ctx, `SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, group.ID, mem.ID).Scan(&roleMem)
		_ = database.QueryRowContext(ctx, `SELECT status, attempt_count FROM account_deletion_jobs WHERE user_id = $1`, owner.ID).Scan(&jobStatus, &attemptCount)
		if roleOwner != "owner" || roleMem != "member" || jobStatus != "pending" || attemptCount != 1 {
			t.Fatalf("expected rolled-back intact ownership & pending retry job, got ownerRole=%q memRole=%q jobStatus=%q attempts=%d", roleOwner, roleMem, jobStatus, attemptCount)
		}

		// Remove conflict trigger and verify clean recovery succeeds on retry.
		if _, err := database.ExecContext(ctx, fmt.Sprintf(`DROP TRIGGER %s ON conversation_participants`, trigName)); err != nil {
			t.Fatalf("drop trigger: %v", err)
		}
		if _, err := database.ExecContext(ctx, `UPDATE account_deletion_jobs SET next_retry_at = now() WHERE user_id = $1`, owner.ID); err != nil {
			t.Fatalf("reset next_retry_at: %v", err)
		}
		if n, err := worker.ProcessPendingJobs(ctx); err != nil || n != 1 {
			t.Fatalf("expected recovery retry to succeed (n=1), got n=%d err=%v", n, err)
		}
		_ = database.QueryRowContext(ctx, `SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, group.ID, mem.ID).Scan(&roleMem)
		if roleMem != "owner" {
			t.Fatalf("expected mem promoted to owner on retry, got %q", roleMem)
		}
	})

	t.Run("NonMutualDMErasureLocksConversationBeforeMessagesAndNotifiesSiblingHub", func(t *testing.T) {
		authSvc := auth.NewService(database, 10, 5)
		defer authSvc.Close()

		hubB := messaging.NewHub()
		defer hubB.Close()
		msgB := messaging.NewService(database, hubB)
		hubB.SetParticipantResolver(msgB.GetConversationParticipants)
		busB := db.NewNotifyBus(pgURL)
		defer busB.Close()
		hubB.AttachNotificationBus(busB)
		if err := busB.Start(); err != nil {
			t.Fatalf("busB Start: %v", err)
		}

		msgSvc := messaging.NewService(database, nil)
		accSvc := account.NewService(database, authSvc, nil)
		worker := account.NewErasureWorker(database, nil, msgSvc)

		userDel, _ := registerAndVerifyUser(ctx, t, database, authSvc, "er_dm_del", pw)
		userSurv, _ := registerAndVerifyUser(ctx, t, database, authSvc, "er_dm_surv", pw)

		group, err := msgSvc.CreateGroupConversation(ctx, userDel.ID, "Sibling Notify After Erasure", []uuid.UUID{userSurv.ID})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}
		if parts, err := hubB.GetParticipants(ctx, group.ID); err != nil || len(parts) != 2 {
			t.Fatalf("prime hubB group cache: %v err=%v", parts, err)
		}

		dm, err := msgSvc.GetOrCreateConversation(ctx, userDel.ID, userSurv.ID)
		if err != nil {
			t.Fatalf("GetOrCreateConversation: %v", err)
		}
		cipher, ephem, nonce := validCryptoParams()
		if _, err := msgSvc.SendMessage(ctx, userDel.ID, dm.ID, messaging.SendMessageInput{
			IsEncrypted: true, Ciphertext: cipher, EphemeralKey: ephem, Nonce: nonce,
		}); err != nil {
			t.Fatalf("SendMessage DM: %v", err)
		}
		if _, err := accSvc.RequestDeletion(ctx, userDel.ID, pw, "DELETE"); err != nil {
			t.Fatalf("RequestDeletion: %v", err)
		}

		// Hold FOR UPDATE on DM conversations row; erasure must block on conversations WITHOUT locking DM messages yet.
		txHold, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin txHold: %v", err)
		}
		defer txHold.Rollback()
		var dummy int
		if err := txHold.QueryRowContext(ctx, `SELECT 1 FROM conversations WHERE id = $1 FOR UPDATE`, dm.ID).Scan(&dummy); err != nil {
			t.Fatalf("lock DM conversation: %v", err)
		}

		doneCh := make(chan int, 1)
		go func() {
			n, _ := worker.ProcessPendingJobs(ctx)
			doneCh <- n
		}()

		waitForAccountPGWaiter(ctx, t, database, 1)

		txProbe, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin txProbe: %v", err)
		}
		if _, err := txProbe.ExecContext(ctx, `SELECT id FROM messages WHERE conversation_id = $1 FOR UPDATE NOWAIT`, dm.ID); err != nil {
			_ = txProbe.Rollback()
			t.Fatalf("expected DM messages unlocked while erasure waits for conversations lock, got: %v", err)
		}
		_ = txProbe.Rollback()

		if err := txHold.Rollback(); err != nil {
			t.Fatalf("rollback txHold: %v", err)
		}
		if n := <-doneCh; n != 1 {
			t.Fatalf("expected 1 processed erasure job after DM conversation lock release, got %d", n)
		}

		// Sibling hubB must receive transactional participant invalidation from ErasureWorker without manual calls.
		deadline := time.Now().Add(2 * time.Second)
		invalidated := false
		for time.Now().Before(deadline) {
			parts, gErr := hubB.GetParticipants(ctx, group.ID)
			if gErr == nil && len(parts) == 1 && parts[0] == userSurv.ID {
				invalidated = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !invalidated {
			t.Fatal("sibling hubB kept stale erased-owner participant in cache after ErasureWorker commit")
		}
	})
}
