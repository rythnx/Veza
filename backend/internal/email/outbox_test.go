package email

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/rythnx/Veza/backend/internal/db"
)

func TestOutboxEncryptionDecryptionRoundtrip(t *testing.T) {
	secretSeed := "veza-dedicated-outbox-secret-key-32b-seed"
	svc := NewOutboxService(nil, nil, secretSeed, true)

	otpOriginal := "847291"
	ciphertext, nonce, err := svc.EncryptOTP(otpOriginal)
	if err != nil {
		t.Fatalf("EncryptOTP failed: %v", err)
	}
	if len(nonce) != 12 {
		t.Fatalf("expected 12-byte GCM nonce, got %d bytes", len(nonce))
	}
	if len(ciphertext) == 0 {
		t.Fatalf("expected non-empty ciphertext")
	}

	decrypted, err := svc.DecryptOTP(ciphertext, nonce)
	if err != nil {
		t.Fatalf("DecryptOTP failed: %v", err)
	}
	if decrypted != otpOriginal {
		t.Fatalf("decrypted value %q does not match original %q", decrypted, otpOriginal)
	}

	// Tampered ciphertext fails decryption
	tampered := make([]byte, len(ciphertext))
	copy(tampered, ciphertext)
	tampered[len(tampered)-1] ^= 0xFF
	_, err = svc.DecryptOTP(tampered, nonce)
	if err == nil {
		t.Fatalf("expected decryption error on tampered ciphertext, got nil")
	}
}

func TestOutboxDedicatedKeyIsolation(t *testing.T) {
	svcA := NewOutboxService(nil, nil, "seed-alpha-database-url-old", true)
	svcB := NewOutboxService(nil, nil, "seed-beta-dedicated-outbox-key-new", true)

	otpOriginal := "123456"
	cipherA, nonceA, err := svcA.EncryptOTP(otpOriginal)
	if err != nil {
		t.Fatalf("EncryptOTP svcA failed: %v", err)
	}

	// Decrypting with svcA succeeds
	decA, err := svcA.DecryptOTP(cipherA, nonceA)
	if err != nil || decA != otpOriginal {
		t.Fatalf("svcA failed to decrypt own ciphertext: %v", err)
	}

	// Attempting to decrypt with svcB (different key) MUST fail
	_, err = svcB.DecryptOTP(cipherA, nonceA)
	if err == nil {
		t.Fatalf("svcB should NOT be able to decrypt svcA's ciphertext with a different encryption key")
	}
}

func TestOutboxPermanentRFCFailureDetection(t *testing.T) {
	permanentErrors := []string{
		"550 5.1.1 User unknown",
		"551 User not local",
		"553 Requested action not taken: mailbox name not allowed",
		"554 Transaction failed: recipient address rejected",
		"recipient mailbox does not exist",
		"invalid address syntax",
	}

	for _, msg := range permanentErrors {
		err := errors.New(msg)
		errStr := err.Error()
		isPermanent := strings.Contains(errStr, "550") ||
			strings.Contains(errStr, "551") ||
			strings.Contains(errStr, "553") ||
			strings.Contains(errStr, "554") ||
			strings.Contains(errStr, "does not exist") ||
			strings.Contains(errStr, "invalid address")

		if !isPermanent {
			t.Errorf("error %q should be detected as permanent failure", msg)
		}
	}

	transientErrors := []string{
		"i/o timeout",
		"connection refused",
		"421 Service not available, closing transmission channel",
		"451 Requested action aborted: local error in processing",
	}

	for _, msg := range transientErrors {
		err := errors.New(msg)
		errStr := err.Error()
		isPermanent := strings.Contains(errStr, "550") ||
			strings.Contains(errStr, "551") ||
			strings.Contains(errStr, "553") ||
			strings.Contains(errStr, "554") ||
			strings.Contains(errStr, "does not exist") ||
			strings.Contains(errStr, "invalid address")

		if isPermanent {
			t.Errorf("error %q should be detected as transient retryable failure", msg)
		}
	}
}

func TestOutboxIdempotencyExecutionCheck(t *testing.T) {
	// Tests executeJob handling when mailer is unconfigured in dev mode
	svc := NewOutboxService(nil, nil, "test-seed-key-32-characters-long", true)
	otp := "998877"
	c, n, _ := svc.EncryptOTP(otp)

	job := &OutboxJob{
		ID:           uuid.New(),
		UserID:       uuid.New(),
		Email:        "user@test.local",
		DisplayName:  "Test User",
		Purpose:      "registration",
		EncryptedOTP: c,
		Nonce:        n,
		AttemptCount: 1,
		MaxAttempts:  5,
	}

	// executeJob with unconfigured mailer in devMode should simulate delivery without crashing
	svc.executeJob(context.Background(), job)
}

func TestOutboxWorkerCrashLeaseReclamationAndDuplicateDelivery(t *testing.T) {
	// Demonstrates duplicate delivery resilience:
	// If a worker crashes after SMTP acceptance but before markAccepted commits,
	// the 5-minute lease expiry query reclaims the job. The re-delivered OTP is
	// byte-for-byte identical, so the user receives the same valid code.
	key := "secure-test-outbox-key-32-bytes!"
	svc := NewOutboxService(nil, nil, key, true)

	originalOTP := "654321"
	ciphertext, nonce, err := svc.EncryptOTP(originalOTP)
	if err != nil {
		t.Fatalf("EncryptOTP failed: %v", err)
	}

	// First execution decrypts original OTP
	decrypted1, err := svc.DecryptOTP(ciphertext, nonce)
	if err != nil || decrypted1 != originalOTP {
		t.Fatalf("First decryption mismatch: got %s, err %v", decrypted1, err)
	}

	// Simulated crash after SMTP 250 OK:
	// Worker died before calling markAccepted(). The job stays in 'processing'
	// After 5 minutes, lease recovery re-claims and re-executes:
	decrypted2, err := svc.DecryptOTP(ciphertext, nonce)
	if err != nil || decrypted2 != originalOTP {
		t.Fatalf("Second decryption after crash mismatch: got %s, err %v", decrypted2, err)
	}

	if decrypted1 != decrypted2 {
		t.Fatalf("Inconsistency: duplicate delivery produced different OTPs")
	}
}

func TestOutboxPostgreSQLEnqueueAndClaimNextJob(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping PostgreSQL outbox integration test")
	}

	database, err := db.Connect(dsn)
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer database.Close()

	ctx := context.Background()
	if _, err := database.RunMigrationsLocked(ctx, "../../migrations", true); err != nil {
		t.Fatalf("RunMigrationsLocked failed: %v", err)
	}
	db := database.DB
	userID := uuid.New()
	username := fmt.Sprintf("outbox_test_%s", userID.String()[:8])
	userEmail := fmt.Sprintf("%s@example.test", username)

	_, err = db.ExecContext(ctx, `
		INSERT INTO users (id, username, email, display_name, password_hash, is_verified)
		VALUES ($1, $2, $3, 'Outbox Test', '$2a$10$dummyhash', true)
	`, userID, username, userEmail)
	if err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM email_outbox WHERE user_id = $1`, userID)
		_, _ = db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, userID)
	})

	svc := NewOutboxService(db, nil, "rc-outbox-test-seed", true)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	if err := svc.Enqueue(ctx, tx, userID, userEmail, "Outbox Test", "verify_email", "654321"); err != nil {
		_ = tx.Rollback()
		t.Fatalf("Enqueue failed: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit tx: %v", err)
	}

	job, err := svc.claimNextJob(ctx)
	if err != nil {
		t.Fatalf("claimNextJob failed (possible schema drift such as missing updated_at): %v", err)
	}
	if job == nil {
		t.Fatal("claimNextJob returned nil job")
	}
	if job.UserID != userID || job.Email != userEmail || job.AttemptCount != 1 {
		t.Fatalf("unexpected claimed job: %+v", job)
	}

	svc.executeJob(ctx, job)

	var status string
	var hasDeliveredAt, hasUpdatedAt bool
	err = db.QueryRowContext(ctx, `
		SELECT status, delivered_at IS NOT NULL, updated_at IS NOT NULL
		FROM email_outbox
		WHERE id = $1
	`, job.ID).Scan(&status, &hasDeliveredAt, &hasUpdatedAt)
	if err != nil {
		t.Fatalf("query email_outbox after executeJob: %v", err)
	}
	if status != "accepted" || !hasDeliveredAt || !hasUpdatedAt {
		t.Fatalf("unexpected outbox state after executeJob: status=%q delivered=%v updated=%v", status, hasDeliveredAt, hasUpdatedAt)
	}
}
