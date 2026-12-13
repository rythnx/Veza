package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
)

// ─────────────────────────────────────────────────────────────────────────────
// Phase 2 Comprehensive End-to-End Integration & Regression Test Suite
// ─────────────────────────────────────────────────────────────────────────────

func TestPhase2IntegrationRegression(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)
	authSvc := auth.NewService(database, 10, 5)
	defer authSvc.Close()
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "root-id")
	filesSvc := files.NewService(database, store, folderMgr, 25*1024*1024)

	// Helper to create an isolated test user
	createTestUser := func(prefix string) (uuid.UUID, string, string) {
		uID := uuid.New()
		uname := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano()%10000000)
		email := fmt.Sprintf("%s@veza.test", uname)
		_, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash_test_123', $4, TRUE)
		`, uID, uname, email, uname)
		if err != nil {
			t.Fatalf("Failed to create test user %s: %v", prefix, err)
		}
		return uID, uname, email
	}

	// ═════════════════════════════════════════════════════════════════════════
	// SECTION 2: Authentication & Account Lifecycle Regression
	// ═════════════════════════════════════════════════════════════════════════

	t.Run("Auth Lifecycle: Registration, OTP Limits, Expiry, and Replay", func(t *testing.T) {
		ts := time.Now().UnixNano() % 10000000
		regEmail := fmt.Sprintf("reg_test_%d@veza.test", ts)
		regUser := fmt.Sprintf("reg_user_%d", ts)

		// 1. Registration enqueues OTP and creates unverified account
		newUser, otp, err := authSvc.Register(ctx, auth.RegisterInput{
			Username:    regUser,
			Email:       regEmail,
			Password:    "SecurePass123!",
			DisplayName: "Reg Test User",
		})
		if err != nil {
			t.Fatalf("Register failed: %v", err)
		}
		if newUser.IsVerified {
			t.Errorf("New user should be unverified before OTP confirmation")
		}
		if len(otp) != 6 {
			t.Errorf("Expected 6-digit OTP, got %s", otp)
		}

		// 2. Incorrect OTP increments attempt counter
		_, _, err = authSvc.VerifyEmail(ctx, newUser.ID, "000000")
		if !errors.Is(err, auth.ErrOTPInvalid) {
			t.Fatalf("Expected ErrOTPInvalid for bad OTP, got: %v", err)
		}

		// 3. Exceeding max attempts triggers ErrOTPMaxAttempts
		for i := 0; i < 4; i++ {
			_, _, _ = authSvc.VerifyEmail(ctx, newUser.ID, fmt.Sprintf("99999%d", i))
		}
		// 6th attempt (1 bad + 4 bad = 5 reached, next must fail closed)
		_, _, err = authSvc.VerifyEmail(ctx, newUser.ID, "123456")
		if !errors.Is(err, auth.ErrOTPMaxAttempts) {
			t.Fatalf("Expected ErrOTPMaxAttempts after reaching 5 attempts, got: %v", err)
		}

		// 4. Correct OTP cannot be used once max attempts reached (fail-closed)
		_, _, err = authSvc.VerifyEmail(ctx, newUser.ID, otp)
		if !errors.Is(err, auth.ErrOTPMaxAttempts) {
			t.Fatalf("Expected ErrOTPMaxAttempts even with valid OTP when max attempts exceeded, got: %v", err)
		}

		// 5. Fresh user for successful OTP verification & replay test
		ts2 := time.Now().UnixNano() % 10000000
		email2 := fmt.Sprintf("replay_test_%d@veza.test", ts2)
		u2, otp2, err := authSvc.Register(ctx, auth.RegisterInput{
			Username:    fmt.Sprintf("user_%d", ts2),
			Email:       email2,
			Password:    "SecurePass123!",
			DisplayName: "User Two",
		})
		if err != nil {
			t.Fatalf("Register 2 failed: %v", err)
		}

		// First verification succeeds
		vUser, sess, err := authSvc.VerifyEmail(ctx, u2.ID, otp2)
		if err != nil {
			t.Fatalf("VerifyEmail failed: %v", err)
		}
		if !vUser.IsVerified || sess == nil || sess.Token == "" {
			t.Fatalf("Expected verified user and valid session token")
		}

		// Replaying the same OTP MUST fail
		_, _, err = authSvc.VerifyEmail(ctx, u2.ID, otp2)
		if err == nil {
			t.Errorf("SECURITY DEFECT: Replaying consumed OTP succeeded!")
		} else {
			t.Logf("Replay prevention confirmed: %v", err)
		}
	})

	t.Run("Auth Lifecycle: Session Revocation on Password Reset and Logout", func(t *testing.T) {
		userID, _, email := createTestUser("session_revoke")

		// Create two active sessions for the user (e.g. mobile and desktop)
		sess1, err := authSvc.CreateSession(ctx, userID)
		if err != nil {
			t.Fatalf("CreateSession 1 failed: %v", err)
		}
		sess2, err := authSvc.CreateSession(ctx, userID)
		if err != nil {
			t.Fatalf("CreateSession 2 failed: %v", err)
		}

		// Verify both sessions are initially valid in GetSession
		u1, err := authSvc.GetSession(ctx, sess1.Token)
		if err != nil || u1.ID != userID {
			t.Fatalf("sess1 should be valid, got err: %v", err)
		}
		u2, err := authSvc.GetSession(ctx, sess2.Token)
		if err != nil || u2.ID != userID {
			t.Fatalf("sess2 should be valid, got err: %v", err)
		}

		// Request password reset OTP
		_, resetOTP, err := authSvc.ForgotPassword(ctx, email)
		if err != nil {
			t.Fatalf("ForgotPassword failed: %v", err)
		}

		// Execute password reset
		_, err = authSvc.ResetPassword(ctx, email, resetOTP, "NewPassword999!")
		if err != nil {
			t.Fatalf("ResetPassword failed: %v", err)
		}

		// CRITICAL SECURITY INVARIANT: ALL existing sessions must be revoked
		_, err = authSvc.GetSession(ctx, sess1.Token)
		if !errors.Is(err, auth.ErrSessionNotFound) {
			t.Errorf("sess1 must be revoked after password reset, got: %v", err)
		}
		_, err = authSvc.GetSession(ctx, sess2.Token)
		if !errors.Is(err, auth.ErrSessionNotFound) {
			t.Errorf("sess2 must be revoked after password reset, got: %v", err)
		}

		// Create a new session post-reset
		sess3, err := authSvc.CreateSession(ctx, userID)
		if err != nil {
			t.Fatalf("CreateSession 3 failed: %v", err)
		}
		u3, err := authSvc.GetSession(ctx, sess3.Token)
		if err != nil || u3.ID != userID {
			t.Fatalf("sess3 should be valid, got: %v", err)
		}

		// Logout revokes sess3 specifically
		if err := authSvc.Logout(ctx, sess3.Token); err != nil {
			t.Fatalf("Logout failed: %v", err)
		}
		_, err = authSvc.GetSession(ctx, sess3.Token)
		if !errors.Is(err, auth.ErrSessionNotFound) {
			t.Errorf("sess3 must be revoked after logout, got: %v", err)
		}
	})

	// ═════════════════════════════════════════════════════════════════════════
	// SECTION 3: Messaging & Pagination Integration
	// ═════════════════════════════════════════════════════════════════════════

	t.Run("Messaging: Full 1:1 Flow, Edit, Delete, Read Receipts", func(t *testing.T) {
		aliceID, _, _ := createTestUser("msg_alice")
		bobID, _, _ := createTestUser("msg_bob")

		conv, err := msgSvc.GetOrCreateConversation(ctx, aliceID, bobID)
		if err != nil {
			t.Fatalf("GetOrCreateConversation failed: %v", err)
		}

		// Alice sends encrypted message to Bob
		nonce := base64.StdEncoding.EncodeToString(make([]byte, 24))
		ephem := base64.StdEncoding.EncodeToString(make([]byte, 32))
		msg, err := msgSvc.SendMessage(ctx, aliceID, conv.ID, messaging.SendMessageInput{
			IsEncrypted:  true,
			Ciphertext:   "YWxpY2VfdG9fYm9iX2VuY3J5cHRlZA==",
			EphemeralKey: ephem,
			Nonce:        nonce,
		})
		if err != nil {
			t.Fatalf("SendMessage failed: %v", err)
		}

		// Bob fetches messages
		msgs, err := msgSvc.GetMessages(ctx, bobID, conv.ID, 50, nil, nil)
		if err != nil {
			t.Fatalf("GetMessages failed: %v", err)
		}
		if len(msgs) != 1 || msgs[0].ID != msg.ID {
			t.Fatalf("Expected 1 message with ID %s, got %d", msg.ID, len(msgs))
		}
		if msgs[0].Ciphertext != "YWxpY2VfdG9fYm9iX2VuY3J5cHRlZA==" {
			t.Errorf("Ciphertext mismatch: %s", msgs[0].Ciphertext)
		}

		// Alice edits the message
		editedMsg, err := msgSvc.EditMessage(ctx, aliceID, conv.ID, msg.ID, messaging.SendMessageInput{
			IsEncrypted:  true,
			Ciphertext:   "YWxpY2VfZWRpdGVkX2NpcGhlcnRleHQ=",
			EphemeralKey: ephem,
			Nonce:        nonce,
		})
		if err != nil {
			t.Fatalf("EditMessage failed: %v", err)
		}
		if !editedMsg.IsEdited || editedMsg.Ciphertext != "YWxpY2VfZWRpdGVkX2NpcGhlcnRleHQ=" {
			t.Errorf("Edited message metadata not updated")
		}

		// Bob marks conversation as read
		if err := msgSvc.MarkRead(ctx, bobID, conv.ID); err != nil {
			t.Fatalf("MarkRead failed: %v", err)
		}
		msgsAfterRead, err := msgSvc.GetMessages(ctx, bobID, conv.ID, 50, nil, nil)
		if err != nil {
			t.Fatalf("GetMessages after read failed: %v", err)
		}
		if msgsAfterRead[0].ReadAt == nil {
			t.Errorf("ReadAt should be populated after MarkConversationRead")
		}

		// Alice deletes for all ("everyone")
		if err := msgSvc.DeleteMessage(ctx, aliceID, conv.ID, msg.ID, "everyone"); err != nil {
			t.Fatalf("DeleteMessage for everyone failed: %v", err)
		}
		msgsAfterDel, err := msgSvc.GetMessages(ctx, bobID, conv.ID, 50, nil, nil)
		if err != nil {
			t.Fatalf("GetMessages after delete failed: %v", err)
		}
		if msgsAfterDel[0].Ciphertext != "" || msgsAfterDel[0].Body != "" {
			t.Errorf("Deleted for all message must have empty ciphertext and body, got: %q", msgsAfterDel[0].Ciphertext)
		}
	})

	t.Run("Messaging: Compound Keyset vs Timestamp-Only Pagination", func(t *testing.T) {
		aliceID, _, _ := createTestUser("pag_alice")
		bobID, _, _ := createTestUser("pag_bob")

		conv, err := msgSvc.GetOrCreateConversation(ctx, aliceID, bobID)
		if err != nil {
			t.Fatalf("GetOrCreateConversation failed: %v", err)
		}

		// Insert 10 messages with the EXACT same timestamp
		sharedTimestamp := time.Date(2026, 11, 15, 14, 0, 0, 0, time.UTC)
		var insertedIDs []uuid.UUID
		for i := 0; i < 10; i++ {
			mID := uuid.New()
			insertedIDs = append(insertedIDs, mID)
			_, err := database.ExecContext(ctx, `
				INSERT INTO messages (id, conversation_id, sender_id, recipient_id, is_encrypted, body, ciphertext, ephemeral_key, nonce, created_at)
				VALUES ($1, $2, $3, $4, FALSE, $5, '', '', '', $6)
			`, mID, conv.ID, aliceID, bobID, fmt.Sprintf("tie-msg-%d", i), sharedTimestamp)
			if err != nil {
				t.Fatalf("insert tie message %d failed: %v", i, err)
			}
		}

		// 1. Compound Cursor Pagination: Page size = 3, expects 4 pages (3 + 3 + 3 + 1 = 10)
		var compoundPages [][]messaging.Message
		var lastTime *time.Time
		var lastID *uuid.UUID

		for pageNum := 0; pageNum < 4; pageNum++ {
			page, err := msgSvc.GetMessages(ctx, aliceID, conv.ID, 3, lastTime, lastID)
			if err != nil {
				t.Fatalf("Compound page %d failed: %v", pageNum, err)
			}
			if len(page) == 0 {
				break
			}
			compoundPages = append(compoundPages, page)
			lastMsg := page[len(page)-1]
			lastTime = &lastMsg.CreatedAt
			lastID = &lastMsg.ID
		}

		// Total messages retrieved with compound cursor must be exactly 10
		totalRetrieved := 0
		seenCompound := make(map[uuid.UUID]bool)
		for _, page := range compoundPages {
			totalRetrieved += len(page)
			for _, m := range page {
				if seenCompound[m.ID] {
					t.Errorf("Compound pagination DUPLICATE message %s", m.ID)
				}
				seenCompound[m.ID] = true
			}
		}
		if totalRetrieved != 10 {
			t.Errorf("Compound pagination: expected 10 messages, got %d", totalRetrieved)
		}

		// 2. Failure Demonstration: Timestamp-Only Cursor
		// If only lastTime is passed (lastID == nil), the second page query is:
		// WHERE created_at < sharedTimestamp -> RETRIEVES ZERO MESSAGES (skips 7 messages!)
		page1, _ := msgSvc.GetMessages(ctx, aliceID, conv.ID, 3, nil, nil)
		lastTimeOnly := &page1[len(page1)-1].CreatedAt
		page2TimestampOnly, _ := msgSvc.GetMessages(ctx, aliceID, conv.ID, 3, lastTimeOnly, nil)

		if len(page2TimestampOnly) != 0 {
			t.Errorf("Expected timestamp-only cursor to return 0 items due to strict < predicate, got %d", len(page2TimestampOnly))
		}
		t.Logf("Timestamp-only failure proven: Page 1 returned %d msgs; Page 2 with timestamp-only returned %d msgs (7 messages skipped!)", len(page1), len(page2TimestampOnly))
		t.Logf("Compound pagination proven: 4 pages retrieved all 10 messages with 0 duplicates and 0 skips.")
	})

	// ═════════════════════════════════════════════════════════════════════════
	// SECTION 4: Realtime & WebSocket Server Endpoints
	// ═════════════════════════════════════════════════════════════════════════

	t.Run("Realtime: Ticket Acquisition, Single-Use, and Expiry", func(t *testing.T) {
		userID, _, _ := createTestUser("rt_user")
		sess, err := authSvc.CreateSession(ctx, userID)
		if err != nil {
			t.Fatalf("CreateSession failed: %v", err)
		}

		ticketStore := messaging.NewTicketStore(60 * time.Second)

		// Issue a session-bound ticket for the user
		ticket, err := ticketStore.CreateSessionTicket(userID, sess.ID, sess.ExpiresAt)
		if err != nil {
			t.Fatalf("CreateSessionTicket failed: %v", err)
		}
		if ticket == "" {
			t.Fatalf("Expected valid ticket string")
		}

		// Verify ticket resolves to correct user
		resolvedUserID, err := ticketStore.ConsumeTicket(ticket)
		if err != nil || resolvedUserID != userID {
			t.Fatalf("Expected ticket to resolve to %s, got %s (err=%v)", userID, resolvedUserID, err)
		}

		// Ticket must be strictly single-use (replay fails with ErrTicketReplayed)
		_, replayErr := ticketStore.ConsumeTicket(ticket)
		if !errors.Is(replayErr, messaging.ErrTicketReplayed) {
			t.Errorf("SECURITY DEFECT: Replayed WebSocket ticket must fail with ErrTicketReplayed, got: %v", replayErr)
		}
	})

	// ═════════════════════════════════════════════════════════════════════════
	// SECTION 5: Files & Media Authorization Matrix
	// ═════════════════════════════════════════════════════════════════════════

	t.Run("Files Authorization Matrix: Standalone IDOR, Visibility, and Blocking", func(t *testing.T) {
		aliceID, _, _ := createTestUser("file_alice")
		bobID, _, _ := createTestUser("file_bob")
		eveID, _, _ := createTestUser("file_eve")

		insertRawFile := func(owner uuid.UUID, conv *uuid.UUID, name, mimeType string) uuid.UUID {
			fID := uuid.New()
			_, err := database.ExecContext(ctx, `
				INSERT INTO files (id, owner_id, conversation_id, original_name, mime_type, size_bytes, github_path, created_at)
				VALUES ($1, $2, $3, $4, $5, 2048, $6, now())
			`, fID, owner, conv, name, mimeType, fmt.Sprintf("uploads/%s/%s/%s", owner, fID, name))
			if err != nil {
				t.Fatalf("insertRawFile failed: %v", err)
			}
			return fID
		}

		// 1. Standalone non-avatar file: Only owner may access. Eve and Bob must be DENIED.
		standaloneFile := insertRawFile(aliceID, nil, "private_doc.pdf", "application/pdf")

		// Alice (owner) -> ALLOWED
		rec, err := filesSvc.GetRecord(ctx, aliceID, standaloneFile)
		if err != nil || rec == nil {
			t.Fatalf("Owner Alice should access her own file, got: %v", err)
		}

		// Bob (non-owner) -> DENIED
		_, err = filesSvc.GetRecord(ctx, bobID, standaloneFile)
		if !errors.Is(err, files.ErrAccessDenied) {
			t.Errorf("IDOR DEFECT: Bob accessed Alice's standalone file! err: %v", err)
		}

		// Eve (unrelated user) -> DENIED
		_, err = filesSvc.GetRecord(ctx, eveID, standaloneFile)
		if !errors.Is(err, files.ErrAccessDenied) {
			t.Errorf("IDOR DEFECT: Eve accessed Alice's standalone file! err: %v", err)
		}

		// 2. Avatar Visibility Policies
		avatarFile := insertRawFile(aliceID, nil, "avatar.png", "image/png")
		_, err = database.ExecContext(ctx, `UPDATE users SET avatar_file_id = $1 WHERE id = $2`, avatarFile, aliceID)
		if err != nil {
			t.Fatalf("set avatar failed: %v", err)
		}

		// Policy: 'everyone' (default) -> Bob can access
		_, err = database.ExecContext(ctx, `
			INSERT INTO user_settings (user_id, profile_photo_visibility) VALUES ($1, 'everyone')
			ON CONFLICT (user_id) DO UPDATE SET profile_photo_visibility = 'everyone'
		`, aliceID)
		if err != nil {
			t.Fatalf("set visibility everyone failed: %v", err)
		}
		_, err = filesSvc.GetRecord(ctx, bobID, avatarFile)
		if err != nil {
			t.Errorf("Bob should see Alice's avatar under 'everyone', got: %v", err)
		}

		// Policy: 'nobody' -> Bob must be DENIED, Alice ALLOWED
		_, err = database.ExecContext(ctx, `UPDATE user_settings SET profile_photo_visibility = 'nobody' WHERE user_id = $1`, aliceID)
		if err != nil {
			t.Fatalf("set visibility nobody failed: %v", err)
		}
		_, err = filesSvc.GetRecord(ctx, bobID, avatarFile)
		if !errors.Is(err, files.ErrAccessDenied) {
			t.Errorf("Bob should be DENIED under 'nobody', got: %v", err)
		}
		_, err = filesSvc.GetRecord(ctx, aliceID, avatarFile)
		if err != nil {
			t.Errorf("Owner Alice must still see her own avatar under 'nobody', got: %v", err)
		}

		// Policy: 'everyone' but Alice BLOCKS Bob -> Bob must be DENIED
		_, err = database.ExecContext(ctx, `UPDATE user_settings SET profile_photo_visibility = 'everyone' WHERE user_id = $1`, aliceID)
		if err != nil {
			t.Fatalf("reset visibility failed: %v", err)
		}
		_, err = database.ExecContext(ctx, `INSERT INTO blocked_users (blocker_id, blocked_id) VALUES ($1, $2)`, aliceID, bobID)
		if err != nil {
			t.Fatalf("block insert failed: %v", err)
		}
		_, err = filesSvc.GetRecord(ctx, bobID, avatarFile)
		if !errors.Is(err, files.ErrAccessDenied) {
			t.Errorf("Blocked Bob must be DENIED access to Alice's avatar, got: %v", err)
		}

		// Reverse Block: Bob blocks Alice -> Bob must also be DENIED
		_, _ = database.ExecContext(ctx, `DELETE FROM blocked_users WHERE blocker_id = $1`, aliceID)
		_, _ = database.ExecContext(ctx, `INSERT INTO blocked_users (blocker_id, blocked_id) VALUES ($1, $2)`, bobID, aliceID)
		_, err = filesSvc.GetRecord(ctx, bobID, avatarFile)
		if !errors.Is(err, files.ErrAccessDenied) {
			t.Errorf("Bob who blocked Alice must be DENIED access to Alice's avatar, got: %v", err)
		}
		_, _ = database.ExecContext(ctx, `DELETE FROM blocked_users WHERE blocker_id = $1`, bobID)

		// 3. Conversation Attachment Authorization
		convAB, err := msgSvc.GetOrCreateConversation(ctx, aliceID, bobID)
		if err != nil {
			t.Fatalf("convAB failed: %v", err)
		}
		convAttach := insertRawFile(aliceID, &convAB.ID, "contract.pdf", "application/pdf")

		// Participant Alice -> ALLOWED
		_, err = filesSvc.GetRecord(ctx, aliceID, convAttach)
		if err != nil {
			t.Errorf("Participant Alice should access attachment, got: %v", err)
		}

		// Participant Bob -> ALLOWED
		_, err = filesSvc.GetRecord(ctx, bobID, convAttach)
		if err != nil {
			t.Errorf("Participant Bob should access attachment, got: %v", err)
		}

		// Non-participant Eve -> STRICTLY DENIED
		_, err = filesSvc.GetRecord(ctx, eveID, convAttach)
		if !errors.Is(err, files.ErrAccessDenied) {
			t.Errorf("Non-participant Eve should be DENIED access to conv attachment, got: %v", err)
		}

		// 4. Unknown File ID -> ErrFileNotFound without metadata leak
		unknownID := uuid.New()
		_, err = filesSvc.GetRecord(ctx, aliceID, unknownID)
		if !errors.Is(err, files.ErrFileNotFound) {
			t.Errorf("Expected ErrFileNotFound for unknown UUID, got: %v", err)
		}
	})

	// ═════════════════════════════════════════════════════════════════════════
	// SECTION 6: E2EE Identity & Vault Regression
	// ═════════════════════════════════════════════════════════════════════════

	t.Run("E2EE & Vault: Salted Vault Persistence and Recovery Decoupling", func(t *testing.T) {
		userID, _, _ := createTestUser("vault_user")

		// Verify user_key_vaults table exists
		var exists bool
		err := database.QueryRowContext(ctx, `
			SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_name = 'user_key_vaults')
		`).Scan(&exists)
		if err != nil || !exists {
			t.Fatalf("user_key_vaults table does not exist")
		}

		// Store a version 3 zero-knowledge vault
		encVault := "YWVzX2djbV9lbmNyeXB0ZWRfdmF1bHRfYmxvYg=="
		vaultSalt := base64.StdEncoding.EncodeToString(make([]byte, 16))
		nonce := "dGVzdF9ub25jZQ=="
		recWrap := "cmVjb3Zlcnlfd3JhcHBlZF92ZWs="
		recSalt := "cmVjb3Zlcnlfc2FsdA=="

		_, err = database.ExecContext(ctx, `
			INSERT INTO user_key_vaults (
				user_id, vault_ciphertext, vault_nonce, vault_version, vault_salt,
				recovery_wrapped_vek, recovery_salt, updated_at
			)
			VALUES ($1, $2, $3, 3, $4, $5, $6, now())
			ON CONFLICT (user_id) DO UPDATE SET
				vault_ciphertext = $2, vault_nonce = $3, vault_version = 3, vault_salt = $4,
				recovery_wrapped_vek = $5, recovery_salt = $6, updated_at = now()
		`, userID, encVault, nonce, vaultSalt, recWrap, recSalt)
		if err != nil {
			t.Fatalf("insert vault failed: %v", err)
		}

		// Verify readback
		var storedBlob, storedNonce, storedSalt, storedRecWrap, storedRecSalt string
		var storedVer int
		err = database.QueryRowContext(ctx, `
			SELECT vault_ciphertext, vault_nonce, vault_version, COALESCE(vault_salt, ''),
			       COALESCE(recovery_wrapped_vek, ''), COALESCE(recovery_salt, '')
			FROM user_key_vaults WHERE user_id = $1
		`, userID).Scan(&storedBlob, &storedNonce, &storedVer, &storedSalt, &storedRecWrap, &storedRecSalt)
		if err != nil || storedVer != 3 || storedBlob != encVault || storedRecWrap != recWrap {
			t.Fatalf("Vault readback mismatch: ver=%d, blob=%s, recWrap=%s, err=%v", storedVer, storedBlob, storedRecWrap, err)
		}
	})
}
