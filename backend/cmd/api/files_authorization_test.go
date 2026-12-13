package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
)

// TestStandaloneMediaAuthorizationPolicy covers all 7 mandated regression scenarios for P0.1:
// 1. User can access their own authorized avatar.
// 2. User can access another user's avatar only if existing visibility policy allows it.
// 3. User cannot access another user's private standalone image using its file ID (P0.1 fix).
// 4. User cannot access another user's conversation attachment.
// 5. Authorized conversation members retain access to their attachments.
// 6. Unknown file IDs do not reveal private storage information.
// 7. Missing or malformed ownership information fails closed.
func TestStandaloneMediaAuthorizationPolicy(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "")
	filesSvc := files.NewService(database, store, folderMgr, 25*1024*1024)

	// Helper to create test user
	createUser := func(prefix string) uuid.UUID {
		uID := uuid.New()
		uname := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano()%10000000)
		email := fmt.Sprintf("%s@veza.test", uname)
		_, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', $4, TRUE)
		`, uID, uname, email, uname)
		if err != nil {
			t.Fatalf("Failed to create user %s: %v", prefix, err)
		}
		// Initialize user settings with default 'everyone'
		_, _ = database.ExecContext(ctx, `
			INSERT INTO user_settings (user_id, profile_photo_visibility, bio_visibility)
			VALUES ($1, 'everyone', 'everyone')
			ON CONFLICT (user_id) DO NOTHING
		`, uID)
		return uID
	}

	alice := createUser("alice_p0")
	bob := createUser("bob_p0")
	charlie := createUser("charlie_p0")
	david := createUser("david_p0")

	// Helper to insert a file record directly into DB
	insertFileRecord := func(ownerID uuid.UUID, convID *uuid.UUID, originalName, mimeType string) uuid.UUID {
		fID := uuid.New()
		ghPath := fmt.Sprintf("uploads/%s/%s/%s", ownerID.String(), fID.String(), originalName)
		_, err := database.ExecContext(ctx, `
			INSERT INTO files (id, owner_id, conversation_id, original_name, mime_type, size_bytes, github_path, created_at)
			VALUES ($1, $2, $3, $4, $5, 1024, $6, now())
		`, fID, ownerID, convID, originalName, mimeType, ghPath)
		if err != nil {
			t.Fatalf("Failed to insert file record: %v", err)
		}
		return fID
	}

	// ─── Scenario 1: User can access their own authorized avatar ───────────────
	avatarAlice := insertFileRecord(alice, nil, "alice_avatar.png", "image/png")
	if err := filesSvc.SetAvatar(ctx, alice, avatarAlice); err != nil {
		t.Fatalf("SetAvatar failed: %v", err)
	}

	recSelf, err := filesSvc.GetRecord(ctx, alice, avatarAlice)
	if err != nil {
		t.Fatalf("Scenario 1 failed: Alice should access her own avatar: %v", err)
	}
	if recSelf.ID != avatarAlice {
		t.Errorf("Scenario 1: expected file ID %s, got %s", avatarAlice, recSelf.ID)
	}

	// ─── Scenario 2: Avatar visibility policies ────────────────────────────────
	// 2a. Default 'everyone': Bob (authenticated) can access Alice's avatar
	recBob, err := filesSvc.GetRecord(ctx, bob, avatarAlice)
	if err != nil {
		t.Fatalf("Scenario 2a failed: Bob should access Alice's public avatar: %v", err)
	}
	if recBob.ID != avatarAlice {
		t.Errorf("Scenario 2a: expected file ID %s, got %s", avatarAlice, recBob.ID)
	}

	// 2b. Default 'everyone': Unauthenticated caller (uuid.Nil) can access Alice's avatar
	recAnon, err := filesSvc.GetRecord(ctx, uuid.Nil, avatarAlice)
	if err != nil {
		t.Fatalf("Scenario 2b failed: unauthenticated caller should access 'everyone' avatar: %v", err)
	}
	if recAnon.ID != avatarAlice {
		t.Errorf("Scenario 2b: expected file ID %s, got %s", avatarAlice, recAnon.ID)
	}

	// 2c. Blocking relationship: Alice blocks Bob -> Bob cannot access Alice's avatar
	_, err = database.ExecContext(ctx, `
		INSERT INTO blocked_users (blocker_id, blocked_id) VALUES ($1, $2)
	`, alice, bob)
	if err != nil {
		t.Fatalf("Failed to insert block: %v", err)
	}
	_, err = filesSvc.GetRecord(ctx, bob, avatarAlice)
	if !errors.Is(err, files.ErrAccessDenied) {
		t.Errorf("Scenario 2c failed: blocked user Bob must be denied Alice's avatar, got: %v", err)
	}

	// 2c-reverse. Reverse blocking relationship: Bob blocks Alice -> Bob still cannot access Alice's avatar
	_, _ = database.ExecContext(ctx, `DELETE FROM blocked_users WHERE blocker_id = $1 AND blocked_id = $2`, alice, bob)
	_, err = database.ExecContext(ctx, `
		INSERT INTO blocked_users (blocker_id, blocked_id) VALUES ($1, $2)
	`, bob, alice)
	if err != nil {
		t.Fatalf("Failed to insert reverse block: %v", err)
	}
	_, err = filesSvc.GetRecord(ctx, bob, avatarAlice)
	if !errors.Is(err, files.ErrAccessDenied) {
		t.Errorf("Scenario 2c-reverse failed: blocker Bob must also be denied Alice's avatar, got: %v", err)
	}
	// Clean up block
	_, _ = database.ExecContext(ctx, `DELETE FROM blocked_users WHERE blocker_id = $1 AND blocked_id = $2`, bob, alice)

	// 2d. Visibility 'contacts': Charlie sets photo visibility to 'contacts'
	avatarCharlie := insertFileRecord(charlie, nil, "charlie_avatar.png", "image/png")
	_ = filesSvc.SetAvatar(ctx, charlie, avatarCharlie)
	_, _ = database.ExecContext(ctx, `
		UPDATE user_settings SET profile_photo_visibility = 'contacts' WHERE user_id = $1
	`, charlie)

	// Bob is NOT a contact of Charlie -> Denied
	_, err = filesSvc.GetRecord(ctx, bob, avatarCharlie)
	if !errors.Is(err, files.ErrAccessDenied) {
		t.Errorf("Scenario 2d (non-contact) failed: Bob should not access Charlie's contacts-only avatar, got: %v", err)
	}

	// Unauthenticated caller -> Denied for 'contacts'
	_, err = filesSvc.GetRecord(ctx, uuid.Nil, avatarCharlie)
	if !errors.Is(err, files.ErrAccessDenied) {
		t.Errorf("Scenario 2d (anon) failed: unauthenticated caller must be denied contacts-only avatar, got: %v", err)
	}

	// Create conversation between Alice and Charlie (making Alice a contact)
	convAliceCharlie := uuid.New()
	_, err = database.ExecContext(ctx, `
		INSERT INTO conversations (id, participant_a, participant_b, is_group)
		VALUES ($1, $2, $3, FALSE)
	`, convAliceCharlie, alice, charlie)
	if err != nil {
		t.Fatalf("Failed to create conversation: %v", err)
	}

	// Alice IS a contact -> Allowed
	recAliceForCharlie, err := filesSvc.GetRecord(ctx, alice, avatarCharlie)
	if err != nil {
		t.Errorf("Scenario 2d (contact) failed: Alice (contact) should access Charlie's avatar, got: %v", err)
	}
	if recAliceForCharlie != nil && recAliceForCharlie.ID != avatarCharlie {
		t.Errorf("Scenario 2d (contact): expected file ID %s, got %s", avatarCharlie, recAliceForCharlie.ID)
	}

	// 2e. Visibility 'nobody': David sets photo visibility to 'nobody'
	avatarDavid := insertFileRecord(david, nil, "david_avatar.png", "image/png")
	_ = filesSvc.SetAvatar(ctx, david, avatarDavid)
	_, _ = database.ExecContext(ctx, `
		UPDATE user_settings SET profile_photo_visibility = 'nobody' WHERE user_id = $1
	`, david)

	// Alice attempts access -> Denied
	_, err = filesSvc.GetRecord(ctx, alice, avatarDavid)
	if !errors.Is(err, files.ErrAccessDenied) {
		t.Errorf("Scenario 2e failed: nobody visibility must deny all non-owners, got: %v", err)
	}
	// David (owner) can still access his own avatar
	recDavidSelf, err := filesSvc.GetRecord(ctx, david, avatarDavid)
	if err != nil || recDavidSelf.ID != avatarDavid {
		t.Errorf("Scenario 2e (owner): David should access his own avatar, got err: %v", err)
	}

	// ─── Scenario 3: P0.1 CORE FIX — Standalone Private Image IDOR Prevention ───
	// Alice uploads a private standalone image (conversation_id IS NULL, NOT set as avatar)
	privateStandalonePhoto := insertFileRecord(alice, nil, "secret_vacation.jpg", "image/jpeg")

	// Alice (owner) can access it
	recAlicePrivate, err := filesSvc.GetRecord(ctx, alice, privateStandalonePhoto)
	if err != nil || recAlicePrivate.ID != privateStandalonePhoto {
		t.Errorf("Scenario 3 (owner): Alice should access her own standalone photo: %v", err)
	}

	// Bob attempts access to Alice's standalone private image using its File ID -> MUST FAIL!
	_, err = filesSvc.GetRecord(ctx, bob, privateStandalonePhoto)
	if !errors.Is(err, files.ErrAccessDenied) {
		t.Fatalf("CRITICAL SECURITY DEFECT: Standalone non-avatar image was accessible to non-owner Bob! Expected ErrAccessDenied, got: %v", err)
	}

	// Charlie attempts access -> MUST FAIL!
	_, err = filesSvc.GetRecord(ctx, charlie, privateStandalonePhoto)
	if !errors.Is(err, files.ErrAccessDenied) {
		t.Fatalf("CRITICAL SECURITY DEFECT: Standalone non-avatar image was accessible to non-owner Charlie! Expected ErrAccessDenied, got: %v", err)
	}

	// Anonymous caller attempts access -> MUST FAIL!
	_, err = filesSvc.GetRecord(ctx, uuid.Nil, privateStandalonePhoto)
	if !errors.Is(err, files.ErrAccessDenied) {
		t.Fatalf("CRITICAL SECURITY DEFECT: Standalone non-avatar image was accessible to anonymous caller! Expected ErrAccessDenied, got: %v", err)
	}

	// ─── Scenario 4: User cannot access another user's conversation attachment ──
	convAB := uuid.New()
	_, err = database.ExecContext(ctx, `
		INSERT INTO conversations (id, participant_a, participant_b, is_group)
		VALUES ($1, $2, $3, FALSE)
	`, convAB, alice, bob)
	if err != nil {
		t.Fatalf("Failed to create convAB: %v", err)
	}
	convAttachment := insertFileRecord(alice, &convAB, "secret_attachment.pdf", "application/pdf")

	// Charlie (not in convAB) attempts access -> MUST FAIL!
	_, err = filesSvc.GetRecord(ctx, charlie, convAttachment)
	if !errors.Is(err, files.ErrAccessDenied) {
		t.Errorf("Scenario 4 failed: non-participant Charlie accessed conv attachment! Expected ErrAccessDenied, got: %v", err)
	}

	// ─── Scenario 5: Authorized conversation members retain access ─────────────
	// Alice (uploader) has access
	recAliceAtt, err := filesSvc.GetRecord(ctx, alice, convAttachment)
	if err != nil || recAliceAtt.ID != convAttachment {
		t.Errorf("Scenario 5 (uploader) failed: Alice should access attachment: %v", err)
	}
	// Bob (recipient in convAB) has access
	recBobAtt, err := filesSvc.GetRecord(ctx, bob, convAttachment)
	if err != nil || recBobAtt.ID != convAttachment {
		t.Errorf("Scenario 5 (participant) failed: Bob should access attachment: %v", err)
	}

	// ─── Scenario 6: Unknown file IDs do not reveal private information ────────
	unknownID := uuid.New()
	_, err = filesSvc.GetRecord(ctx, alice, unknownID)
	if !errors.Is(err, files.ErrFileNotFound) {
		t.Errorf("Scenario 6 failed: unknown file ID must return ErrFileNotFound, got: %v", err)
	}

	// ─── Scenario 7: Missing or malformed ownership information fails closed ───
	// File with orphaned owner (non-existent user ID)
	orphanedOwner := uuid.New()
	orphanedFileID := uuid.New()
	_, err = database.ExecContext(ctx, `
		INSERT INTO files (id, owner_id, conversation_id, original_name, mime_type, size_bytes, github_path, created_at)
		VALUES ($1, $2, NULL, 'orphan.png', 'image/png', 500, 'uploads/orphan/file.png', now())
	`, orphanedFileID, orphanedOwner)
	if err != nil {
		// Foreign key constraint might reject if FK exists; if so, simulate via mock or verify constraint
		t.Logf("FK constraint prevented orphaned file insertion (secure database schema): %v", err)
	} else {
		// If inserted, non-owner Bob accessing orphaned file must fail closed
		_, err = filesSvc.GetRecord(ctx, bob, orphanedFileID)
		if !errors.Is(err, files.ErrAccessDenied) {
			t.Errorf("Scenario 7 failed: orphaned file access must fail closed with ErrAccessDenied, got: %v", err)
		}
	}
}
