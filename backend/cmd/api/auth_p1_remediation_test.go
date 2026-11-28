package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
)

func TestPasswordResetSessionRevocation(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	authSvc := auth.NewService(database, 15, 5)
	defer authSvc.Close()

	// 1. Create Alice and Bob
	aliceEmail := fmt.Sprintf("alice-p11-%d@example.com", time.Now().UnixNano())
	alicePass1 := "AlicePass123!@#"
	alicePass2 := "AliceNewPass456!@#"
	aliceUsername := fmt.Sprintf("alicep11%d", time.Now().UnixNano()%100000)
	aliceID := createVerifiedUser(t, database, aliceEmail, aliceUsername, alicePass1)

	bobEmail := fmt.Sprintf("bob-p11-%d@example.com", time.Now().UnixNano())
	bobPass := "BobPass123!@#"
	bobUsername := fmt.Sprintf("bobp11%d", time.Now().UnixNano()%100000)
	bobID := createVerifiedUser(t, database, bobEmail, bobUsername, bobPass)

	// 2. Alice logs in from two distinct devices
	aliceSes1, err := authSvc.CreateSession(ctx, aliceID)
	if err != nil {
		t.Fatalf("Failed to create Alice session 1: %v", err)
	}
	aliceSes2, err := authSvc.CreateSession(ctx, aliceID)
	if err != nil {
		t.Fatalf("Failed to create Alice session 2: %v", err)
	}

	// 3. Bob logs in from his device
	bobSes, err := authSvc.CreateSession(ctx, bobID)
	if err != nil {
		t.Fatalf("Failed to create Bob session: %v", err)
	}

	// 4. Verify all sessions are initially valid and cached
	if _, err := authSvc.GetSession(ctx, aliceSes1.Token); err != nil {
		t.Fatalf("Alice session 1 should be valid: %v", err)
	}
	if _, err := authSvc.GetSession(ctx, aliceSes2.Token); err != nil {
		t.Fatalf("Alice session 2 should be valid: %v", err)
	}
	if _, err := authSvc.GetSession(ctx, bobSes.Token); err != nil {
		t.Fatalf("Bob session should be valid: %v", err)
	}

	// 5. Alice requests forgot-password OTP
	_, otp, err := authSvc.ForgotPassword(ctx, aliceEmail)
	if err != nil {
		t.Fatalf("ForgotPassword failed: %v", err)
	}
	if otp == "" {
		t.Fatal("Expected OTP string, got empty")
	}

	// 6. Alice resets password with valid OTP
	resetUserID, err := authSvc.ResetPassword(ctx, aliceEmail, otp, alicePass2)
	if err != nil {
		t.Fatalf("ResetPassword failed: %v", err)
	}
	if resetUserID != aliceID {
		t.Fatalf("Expected reset user ID %s, got %s", aliceID, resetUserID)
	}

	// 7. MANDATORY SECURITY ASSERTION (P1.1):
	// Both of Alice's old sessions MUST be revoked immediately
	_, err = authSvc.GetSession(ctx, aliceSes1.Token)
	if !errors.Is(err, auth.ErrSessionNotFound) {
		t.Errorf("CRITICAL SECURITY DEFECT (P1.1): Alice session 1 was not revoked! Expected ErrSessionNotFound, got %v", err)
	}

	_, err = authSvc.GetSession(ctx, aliceSes2.Token)
	if !errors.Is(err, auth.ErrSessionNotFound) {
		t.Errorf("CRITICAL SECURITY DEFECT (P1.1): Alice session 2 was not revoked! Expected ErrSessionNotFound, got %v", err)
	}

	// 8. Verify in database that revoked_at IS NOT NULL for Alice's sessions
	var activeCountAlice int
	err = database.QueryRowContext(ctx, `
		SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL
	`, aliceID).Scan(&activeCountAlice)
	if err != nil {
		t.Fatalf("Query active sessions for Alice failed: %v", err)
	}
	if activeCountAlice != 0 {
		t.Errorf("Expected 0 active sessions for Alice in DB, found %d", activeCountAlice)
	}

	// 9. Unrelated user Bob's session MUST remain active and unaffected
	bobUser, err := authSvc.GetSession(ctx, bobSes.Token)
	if err != nil {
		t.Errorf("Bob's session should remain valid after Alice's password reset: %v", err)
	}
	if bobUser != nil && bobUser.ID != bobID {
		t.Errorf("Expected Bob's user ID %s, got %s", bobID, bobUser.ID)
	}

	// 10. Alice CANNOT login with old password, CAN login with new password
	_, _, err = authSvc.Login(ctx, aliceEmail, alicePass1)
	if !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("Expected login with old password to fail with ErrInvalidCredentials, got %v", err)
	}

	loginUser, _, err := authSvc.Login(ctx, aliceEmail, alicePass2)
	if err != nil {
		t.Fatalf("Expected login with new password to succeed, got %v", err)
	}
	if loginUser.ID != aliceID {
		t.Errorf("Expected logged in user %s, got %s", aliceID, loginUser.ID)
	}
}

func TestOTPAttemptCounterReliability(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	maxAttempts := 3
	authSvc := auth.NewService(database, 15, maxAttempts)
	defer authSvc.Close()

	email := fmt.Sprintf("otp-test-%d@example.com", time.Now().UnixNano())
	password := "SecurePass123!@#"
	username := fmt.Sprintf("otptest%d", time.Now().UnixNano()%100000)
	userID := createVerifiedUser(t, database, email, username, password)

	// Request password reset OTP
	_, correctOTP, err := authSvc.ForgotPassword(ctx, email)
	if err != nil {
		t.Fatalf("ForgotPassword failed: %v", err)
	}

	// Query OTP record ID
	var evID uuid.UUID
	var attemptCount int
	err = database.QueryRowContext(ctx, `
		SELECT id, attempt_count FROM email_verifications
		WHERE user_id = $1 AND purpose = 'password_reset'
		ORDER BY created_at DESC LIMIT 1
	`, userID).Scan(&evID, &attemptCount)
	if err != nil {
		t.Fatalf("Query OTP record failed: %v", err)
	}
	if attemptCount != 0 {
		t.Fatalf("Initial attempt count should be 0, got %d", attemptCount)
	}

	// 1. Submit invalid OTP attempts sequentially and verify atomic counter increments
	for i := 1; i <= maxAttempts; i++ {
		_, err = authSvc.ResetPassword(ctx, email, "000000", "NewValidPass123!@#")
		if !errors.Is(err, auth.ErrOTPInvalid) {
			t.Fatalf("Attempt %d: expected ErrOTPInvalid, got %v", i, err)
		}

		// Verify attempt_count was committed to PostgreSQL
		err = database.QueryRowContext(ctx, `
			SELECT attempt_count FROM email_verifications WHERE id = $1
		`, evID).Scan(&attemptCount)
		if err != nil {
			t.Fatalf("Query attempt count failed: %v", err)
		}
		if attemptCount != i {
			t.Errorf("Expected attempt count %d, got %d in database", i, attemptCount)
		}
	}

	// 2. Next attempt must be rejected with ErrOTPMaxAttempts
	_, err = authSvc.ResetPassword(ctx, email, "000000", "NewValidPass123!@#")
	if !errors.Is(err, auth.ErrOTPMaxAttempts) {
		t.Fatalf("Expected ErrOTPMaxAttempts after reaching limit, got: %v", err)
	}

	// 3. Even with the CORRECT OTP, it MUST be rejected fail-closed due to attempt limit!
	_, err = authSvc.ResetPassword(ctx, email, correctOTP, "NewValidPass123!@#")
	if !errors.Is(err, auth.ErrOTPMaxAttempts) {
		t.Fatalf("CRITICAL SECURITY DEFECT (P1.2): Correct OTP accepted after reaching max attempts! Got: %v", err)
	}
}

func TestConcurrentOTPVerificationAttempts(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	maxAttempts := 5
	authSvc := auth.NewService(database, 15, maxAttempts)
	defer authSvc.Close()

	email := fmt.Sprintf("otp-conc-%d@example.com", time.Now().UnixNano())
	password := "SecurePass123!@#"
	username := fmt.Sprintf("otpconc%d", time.Now().UnixNano()%100000)
	userID := createVerifiedUser(t, database, email, username, password)

	_, _, err := authSvc.ForgotPassword(ctx, email)
	if err != nil {
		t.Fatalf("ForgotPassword failed: %v", err)
	}

	// Launch 10 concurrent invalid OTP attempts
	concurrentCount := 10
	var wg sync.WaitGroup
	errs := make([]error, concurrentCount)

	for i := 0; i < concurrentCount; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = authSvc.ResetPassword(ctx, email, "111111", "NewValidPass123!@#")
		}(i)
	}
	wg.Wait()

	// Every request must fail with either ErrOTPInvalid or ErrOTPMaxAttempts
	for idx, err := range errs {
		if !errors.Is(err, auth.ErrOTPInvalid) && !errors.Is(err, auth.ErrOTPMaxAttempts) {
			t.Errorf("Request %d had unexpected error: %v", idx, err)
		}
	}

	// Verify attempt count in database is at least maxAttempts
	var finalAttemptCount int
	err = database.QueryRowContext(ctx, `
		SELECT attempt_count FROM email_verifications
		WHERE user_id = $1 AND purpose = 'password_reset'
		ORDER BY created_at DESC LIMIT 1
	`, userID).Scan(&finalAttemptCount)
	if err != nil {
		t.Fatalf("Query final attempt count failed: %v", err)
	}

	if finalAttemptCount < maxAttempts {
		t.Errorf("Expected final attempt count >= %d, got %d", maxAttempts, finalAttemptCount)
	}
}
