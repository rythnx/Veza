package messaging_test

import (
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/messaging"
)

func TestVEZA007_SendMessageSerializesWithGroupRemovalAndZeroDeadlocks(t *testing.T) {
	database := getMessagingTestDB(t)
	defer database.Close()
	ctx := context.Background()

	owner := createTestUser(ctx, t, database)
	svc := messaging.NewService(database, messaging.NewHub())
	ct, ephem, nonce := validCryptoParams()

	// Test across 15 independent iterations to catch any interleaving race or deadlock.
	for i := 0; i < 15; i++ {
		member := createTestUser(ctx, t, database)
		group, err := svc.CreateGroupConversation(ctx, owner, "Race Test Group", []uuid.UUID{member})
		if err != nil {
			t.Fatalf("CreateGroupConversation[%d]: %v", i, err)
		}

		// Hold conversation FOR UPDATE briefly in a background removal tx OR synchronize Remove vs Send concurrently
		start := make(chan struct{})
		var wg sync.WaitGroup
		var removeErr, sendErr error

		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			removeErr = svc.RemoveParticipantFromGroup(ctx, group.ID, owner, member)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, sendErr = svc.SendMessage(ctx, member, group.ID, messaging.SendMessageInput{
				IsEncrypted:  true,
				Ciphertext:   ct,
				EphemeralKey: ephem,
				Nonce:        nonce,
			})
		}()

		close(start)
		wg.Wait()

		if removeErr != nil {
			t.Fatalf("iter %d: RemoveParticipantFromGroup failed unexpectedly: %v", i, removeErr)
		}
		// Regardless of which won first, sending a SECOND time after removal commits MUST always fail!
		_, postErr := svc.SendMessage(ctx, member, group.ID, messaging.SendMessageInput{
			IsEncrypted:  true,
			Ciphertext:   ct,
			EphemeralKey: ephem,
			Nonce:        nonce,
		})
		if !errors.Is(postErr, messaging.ErrNotParticipant) {
			t.Fatalf("iter %d: expected ErrNotParticipant after removal, got %v", i, postErr)
		}
		if sendErr != nil && !errors.Is(sendErr, messaging.ErrNotParticipant) {
			t.Fatalf("iter %d: unexpected concurrent SendMessage error (must succeed or return ErrNotParticipant, never deadlock): %v", i, sendErr)
		}
	}
}

func TestVEZA007_DeterministicTOCTOURemovalInsideTx(t *testing.T) {
	database := getMessagingTestDB(t)
	defer database.Close()
	ctx := context.Background()

	owner := createTestUser(ctx, t, database)
	member := createTestUser(ctx, t, database)
	svc := messaging.NewService(database, messaging.NewHub())
	group, err := svc.CreateGroupConversation(ctx, owner, "Deterministic Lock Group", []uuid.UUID{member})
	if err != nil {
		t.Fatalf("CreateGroupConversation: %v", err)
	}

	// Simulate an in-flight RemoveParticipant lock: hold FOR UPDATE on conversation, start SendMessage in goroutine,
	// delete member and commit, verify SendMessage waits and observes removal -> ErrNotParticipant!
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer tx.Rollback()

	var isGroup bool
	if err := tx.QueryRowContext(ctx, "SELECT is_group FROM conversations WHERE id = $1 FOR UPDATE", group.ID).Scan(&isGroup); err != nil {
		t.Fatalf("lock conversation: %v", err)
	}

	ct, ephem, nonce := validCryptoParams()
	sendRes := make(chan error, 1)
	go func() {
		_, err := svc.SendMessage(ctx, member, group.ID, messaging.SendMessageInput{
			IsEncrypted:  true,
			Ciphertext:   ct,
			EphemeralKey: ephem,
			Nonce:        nonce,
		})
		sendRes <- err
	}()

	// Wait until SendMessage's tx is actually blocked on the PostgreSQL conversation row lock!
	waitForPGWaiter(ctx, t, database, 1)

	if _, err := tx.ExecContext(ctx, "DELETE FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2", group.ID, member); err != nil {
		t.Fatalf("delete member inside tx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit removal tx: %v", err)
	}

	if err := <-sendRes; !errors.Is(err, messaging.ErrNotParticipant) {
		t.Fatalf("VEZA-007 REGRESSION: SendMessage bypassed in-flight removal and returned: %v", err)
	}

	var msgCount int
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM messages WHERE conversation_id = $1", group.ID).Scan(&msgCount)
	if msgCount != 0 {
		t.Fatalf("expected 0 messages committed by removed member, got %d", msgCount)
	}
}

func TestVEZA007_ConcurrentEditVsDeleteEveryoneLeavesZeroOrphanRevisions(t *testing.T) {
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

	ct, ephem, nonce := validCryptoParams()
	for i := 0; i < 15; i++ {
		msg, err := svc.SendMessage(ctx, alice, conv.ID, messaging.SendMessageInput{
			IsEncrypted:  true,
			Ciphertext:   ct,
			EphemeralKey: ephem,
			Nonce:        nonce,
		})
		if err != nil {
			t.Fatalf("SendMessage[%d]: %v", i, err)
		}

		// Force Alice edit to happen either strictly before OR strictly after DeleteMessage(everyone),
		// ensuring zero orphan revisions survive once DeleteMessage completes!
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, _ = svc.EditMessage(ctx, alice, conv.ID, msg.ID, messaging.SendMessageInput{
				IsEncrypted:  true,
				Ciphertext:   base64.StdEncoding.EncodeToString([]byte("concurrent-edit-ciphertext")),
				EphemeralKey: ephem,
				Nonce:        nonce,
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			if err := svc.DeleteMessage(ctx, alice, conv.ID, msg.ID, "everyone"); err != nil {
				t.Errorf("DeleteMessage[%d]: %v", i, err)
			}
		}()
		close(start)
		wg.Wait()

		var revCount int
		_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM message_revisions WHERE message_id = $1", msg.ID).Scan(&revCount)
		if revCount != 0 {
			t.Fatalf("iter %d: concurrent edit/delete left %d orphan edit revisions!", i, revCount)
		}
	}
}

func TestVEZA007_ConcurrentGroupRoleUpdateAndLeavePreservesSingleOwner(t *testing.T) {
	database := getMessagingTestDB(t)
	defer database.Close()
	ctx := context.Background()

	svc := messaging.NewService(database, messaging.NewHub())
	owner := createTestUser(ctx, t, database)
	admin1 := createTestUser(ctx, t, database)
	admin2 := createTestUser(ctx, t, database)

	group, err := svc.CreateGroupConversation(ctx, owner, "Role Contention Group", []uuid.UUID{admin1, admin2})
	if err != nil {
		t.Fatalf("CreateGroupConversation: %v", err)
	}

	if err := svc.UpdateParticipantRole(ctx, group.ID, owner, admin1, "admin"); err != nil {
		t.Fatalf("promote admin1: %v", err)
	}
	if err := svc.UpdateParticipantRole(ctx, group.ID, owner, admin2, "admin"); err != nil {
		t.Fatalf("promote admin2: %v", err)
	}

	// Owner concurrently triggers LeaveGroup while transferring ownership to admin1;
	// zero deadlocks must occur and exactly 1 owner must remain!
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_ = svc.UpdateParticipantRole(ctx, group.ID, owner, admin1, "owner")
	}()
	go func() {
		defer wg.Done()
		<-start
		_ = svc.LeaveGroup(ctx, group.ID, owner)
	}()
	close(start)
	wg.Wait()

	var ownerCount int
	if err := database.QueryRowContext(ctx, "SELECT COUNT(*) FROM conversation_participants WHERE conversation_id = $1 AND role = 'owner'", group.ID).Scan(&ownerCount); err != nil {
		t.Fatalf("count owners: %v", err)
	}
	if ownerCount != 1 {
		t.Fatalf("expected exactly 1 group owner after concurrent leave/transfer, got %d", ownerCount)
	}
}
