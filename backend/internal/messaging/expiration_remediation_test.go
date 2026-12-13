package messaging_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
)

func TestVEZA006_DeleteEveryonePurgesRevisionsPinsAndReactions(t *testing.T) {
	database := getMessagingTestDB(t)
	defer database.Close()
	ctx := context.Background()

	alice := createTestUser(ctx, t, database)
	bob := createTestUser(ctx, t, database)
	svc := messaging.NewService(database, messaging.NewHub())

	conv, err := svc.GetOrCreateConversation(ctx, alice, bob)
	if err != nil {
		t.Fatalf("GetOrCreateConversation: %v", err)
	}

	ct1, ephem, nonce := validCryptoParams()
	msg, err := svc.SendMessage(ctx, alice, conv.ID, messaging.SendMessageInput{
		IsEncrypted:  true,
		Ciphertext:   ct1,
		EphemeralKey: ephem,
		Nonce:        nonce,
	})
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	// Edit twice so historical ciphertexts live in message_revisions
	ct2 := base64.StdEncoding.EncodeToString([]byte("second-edited-ciphertext-payload"))
	if _, err := svc.EditMessage(ctx, alice, conv.ID, msg.ID, messaging.SendMessageInput{
		IsEncrypted:  true,
		Ciphertext:   ct2,
		EphemeralKey: ephem,
		Nonce:        nonce,
	}); err != nil {
		t.Fatalf("EditMessage 1: %v", err)
	}
	ct3 := base64.StdEncoding.EncodeToString([]byte("third-edited-ciphertext-payload"))
	if _, err := svc.EditMessage(ctx, alice, conv.ID, msg.ID, messaging.SendMessageInput{
		IsEncrypted:  true,
		Ciphertext:   ct3,
		EphemeralKey: ephem,
		Nonce:        nonce,
	}); err != nil {
		t.Fatalf("EditMessage 2: %v", err)
	}

	// Pin & react to the message too
	if err := svc.PinMessage(ctx, alice, conv.ID, msg.ID); err != nil {
		t.Fatalf("PinMessage: %v", err)
	}
	if err := svc.AddReaction(ctx, bob, conv.ID, msg.ID, "🔥"); err != nil {
		t.Fatalf("AddReaction: %v", err)
	}

	var revCount int
	if err := database.QueryRowContext(ctx, "SELECT COUNT(*) FROM message_revisions WHERE message_id = $1", msg.ID).Scan(&revCount); err != nil || revCount != 2 {
		t.Fatalf("expected 2 revisions before delete, got count=%d err=%v", revCount, err)
	}

	// Delete for everyone MUST wipe ciphertext, ephemeral_key, nonce, AND all message_revisions, pins, reactions
	if err := svc.DeleteMessage(ctx, alice, conv.ID, msg.ID, "everyone"); err != nil {
		t.Fatalf("DeleteMessage(everyone): %v", err)
	}

	var remainingRevs, remainingPins, remainingReacts int
	if err := database.QueryRowContext(ctx, "SELECT COUNT(*) FROM message_revisions WHERE message_id = $1", msg.ID).Scan(&remainingRevs); err != nil {
		t.Fatalf("count remaining revisions: %v", err)
	}
	if remainingRevs != 0 {
		t.Fatalf("VEZA-006 REGRESSION: %d historical edit revisions survived delete-for-everyone", remainingRevs)
	}
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM pinned_messages WHERE message_id = $1", msg.ID).Scan(&remainingPins)
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM message_reactions WHERE message_id = $1", msg.ID).Scan(&remainingReacts)
	if remainingPins != 0 || remainingReacts != 0 {
		t.Fatalf("expected pins and reactions removed on delete-for-everyone, got pins=%d reacts=%d", remainingPins, remainingReacts)
	}

	var storedCT, storedBody, storedEphem, storedNonce string
	var delAll, isEdited bool
	err = database.QueryRowContext(ctx, `
		SELECT COALESCE(ciphertext,''), COALESCE(body,''), COALESCE(ephemeral_key,''), COALESCE(nonce,''), deleted_for_all, is_edited
		FROM messages WHERE id = $1
	`, msg.ID).Scan(&storedCT, &storedBody, &storedEphem, &storedNonce, &delAll, &isEdited)
	if err != nil {
		t.Fatalf("query scrubbed message: %v", err)
	}
	if !delAll || isEdited || storedCT != "" || storedBody != "" || storedEphem != "" || storedNonce != "" {
		t.Fatalf("message cryptographic fields were not scrubbed cleanly: delAll=%v isEdited=%v ct=%q ephem=%q nonce=%q", delAll, isEdited, storedCT, storedEphem, storedNonce)
	}
}

func TestVEZA005_ExpirationWorkerPurgesExpiredDataAndQueuesUnreferencedMedia(t *testing.T) {
	database := getMessagingTestDB(t)
	defer database.Close()
	ctx := context.Background()

	alice := createTestUser(ctx, t, database)
	bob := createTestUser(ctx, t, database)
	svc := messaging.NewService(database, messaging.NewHub())
	worker := messaging.NewExpirationWorker(svc)
	defer worker.Stop()

	conv, err := svc.GetOrCreateConversation(ctx, alice, bob)
	if err != nil {
		t.Fatalf("GetOrCreateConversation: %v", err)
	}

	ct, ephem, nonce := validCryptoParams()

	// Exclusive file referenced only by expired message -> must be queued for cleanup
	exclusiveFile := createTestFile(ctx, t, database, alice, "drive-expired-excl-"+uuid.NewString())
	// Shared file referenced by BOTH an expired message and a live non-expiring message -> must stay active!
	sharedFile := createTestFile(ctx, t, database, alice, "drive-expired-shared-"+uuid.NewString())

	expMsg, err := svc.SendMessage(ctx, alice, conv.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        ct,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{exclusiveFile, sharedFile},
	})
	if err != nil {
		t.Fatalf("SendMessage expired: %v", err)
	}
	// Edit expired message so message_revisions exists, and pin/react to it
	if _, err := svc.EditMessage(ctx, alice, conv.ID, expMsg.ID, messaging.SendMessageInput{
		IsEncrypted:  true,
		Ciphertext:   base64.StdEncoding.EncodeToString([]byte("edited-before-expiry")),
		EphemeralKey: ephem,
		Nonce:        nonce,
	}); err != nil {
		t.Fatalf("EditMessage before expiry: %v", err)
	}
	_ = svc.PinMessage(ctx, alice, conv.ID, expMsg.ID)
	_ = svc.AddReaction(ctx, bob, conv.ID, expMsg.ID, "⏳")

	// Live non-expiring message sharing sharedFile and replying to expMsg
	liveMsg, err := svc.SendMessage(ctx, bob, conv.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        ct,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		ReplyToID:         &expMsg.ID,
		AttachmentFileIDs: []uuid.UUID{sharedFile},
	})
	if err != nil {
		t.Fatalf("SendMessage live: %v", err)
	}

	// Mark expMsg expired in DB (simulating timer elapsing)
	if _, err := database.ExecContext(ctx, "UPDATE messages SET expires_at = now() - INTERVAL '5 seconds' WHERE id = $1", expMsg.ID); err != nil {
		t.Fatalf("backdate expires_at: %v", err)
	}

	// Run two concurrent ExpirationWorkers across same DB to verify SKIP LOCKED contention safety
	var wg sync.WaitGroup
	totalPurged := make(chan int, 2)
	worker2 := messaging.NewExpirationWorker(svc)
	defer worker2.Stop()

	for _, w := range []*messaging.ExpirationWorker{worker, worker2} {
		wg.Add(1)
		go func(wk *messaging.ExpirationWorker) {
			defer wg.Done()
			n, err := wk.PurgeExpiredBatch(ctx, 10)
			if err != nil {
				t.Errorf("concurrent PurgeExpiredBatch failed: %v", err)
				return
			}
			totalPurged <- n
		}(w)
	}
	wg.Wait()
	close(totalPurged)

	sumPurged := 0
	for n := range totalPurged {
		sumPurged += n
	}
	if sumPurged < 1 {
		t.Fatalf("expected at least 1 expired message purged (test's own expMsg), got %d", sumPurged)
	}

	// Verify expMsg and all child rows (revisions, attachments, pins, reactions) were deleted
	var msgExists, revCount, pinCount, reactCount, attCount int
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM messages WHERE id = $1", expMsg.ID).Scan(&msgExists)
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM message_revisions WHERE message_id = $1", expMsg.ID).Scan(&revCount)
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM pinned_messages WHERE message_id = $1", expMsg.ID).Scan(&pinCount)
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM message_reactions WHERE message_id = $1", expMsg.ID).Scan(&reactCount)
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM message_attachments WHERE message_id = $1", expMsg.ID).Scan(&attCount)
	if msgExists != 0 || revCount != 0 || pinCount != 0 || reactCount != 0 || attCount != 0 {
		t.Fatalf("expired message residue found: msg=%d rev=%d pin=%d react=%d att=%d", msgExists, revCount, pinCount, reactCount, attCount)
	}

	// Verify liveMsg survived and its reply_to_id was set NULL safely
	var liveReplyID *uuid.UUID
	if err := database.QueryRowContext(ctx, "SELECT reply_to_id FROM messages WHERE id = $1", liveMsg.ID).Scan(&liveReplyID); err != nil {
		t.Fatalf("liveMsg vanished: %v", err)
	}
	if liveReplyID != nil {
		t.Fatalf("expected liveMsg.reply_to_id SET NULL after expired parent deletion, got %v", *liveReplyID)
	}

	// Verify exclusiveFile queued pending_delete while sharedFile remains active!
	var exclStatus, sharedStatus string
	_ = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", exclusiveFile).Scan(&exclStatus)
	_ = database.QueryRowContext(ctx, "SELECT status FROM files WHERE id = $1", sharedFile).Scan(&sharedStatus)
	if exclStatus != "pending_delete" {
		t.Fatalf("expected exclusiveFile status 'pending_delete', got %q", exclStatus)
	}
	if sharedStatus != "active" {
		t.Fatalf("expected sharedFile to remain 'active', got %q", sharedStatus)
	}

	// Verify HasActiveFileReferences respects expired messages even before worker runs
	soonExpFile := createTestFile(ctx, t, database, alice, "drive-soon-exp-"+uuid.NewString())
	soonExpMsg, err := svc.SendMessage(ctx, alice, conv.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        ct,
		EphemeralKey:      ephem,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{soonExpFile},
	})
	if err != nil {
		t.Fatalf("SendMessage soonExp: %v", err)
	}
	_, _ = database.ExecContext(ctx, "UPDATE messages SET expires_at = now() - INTERVAL '2 seconds' WHERE id = $1", soonExpMsg.ID)
	hasRefs, err := files.HasActiveFileReferences(ctx, database, soonExpFile)
	if err != nil || hasRefs {
		t.Fatalf("HasActiveFileReferences should ignore expired message attachments: hasRefs=%v err=%v", hasRefs, err)
	}

	// Drain cleanup jobs queue (prior tests may leave earlier queued jobs ahead in FIFO order)
	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	filesSvc := files.NewService(database, mockStore, folderMgr, 25*1024*1024)
	cw := files.NewCleanupWorker(filesSvc)
	for i := 0; i < 20; i++ {
		n, err := cw.ProcessPendingJobs(ctx)
		if err != nil {
			t.Fatalf("CleanupWorker.ProcessPendingJobs: %v", err)
		}
		if n == 0 {
			break
		}
	}
	var exclRows int
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM files WHERE id = $1", exclusiveFile).Scan(&exclRows)
	if exclRows != 0 {
		t.Fatalf("expected exclusiveFile row removed after CleanupWorker run, got %d", exclRows)
	}
	_ = fmt.Sprintf("verified")
}
