package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/messaging"
)

func TestMessagingBlockCheckFailClosed(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)

	// Helper to create test user
	createUser := func(prefix string) uuid.UUID {
		uID := uuid.New()
		uname := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano()%1000000)
		_, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name)
			VALUES ($1, $2, $3, 'hash123', $4)
		`, uID, uname, uname+"@veza.test", uname)
		if err != nil {
			t.Fatalf("Failed to insert user %s: %v", prefix, err)
		}
		return uID
	}

	alice := createUser("alice_blk")
	bob := createUser("bob_blk")

	conv, err := msgSvc.GetOrCreateConversation(ctx, alice, bob)
	if err != nil {
		t.Fatalf("Failed to create conversation between Alice and Bob: %v", err)
	}

	ephemB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nonceB64 := base64.StdEncoding.EncodeToString(make([]byte, 24))
	msgInput := messaging.SendMessageInput{
		IsEncrypted:  true,
		Ciphertext:   "SGVsbG8gV29ybGQ=",
		EphemeralKey: ephemB64,
		Nonce:        nonceB64,
	}

	// ─── Scenario 1: No block relationship — messaging succeeds ───────────────
	msg1, err := msgSvc.SendMessage(ctx, alice, conv.ID, msgInput)
	if err != nil {
		t.Fatalf("Scenario 1: SendMessage failed when not blocked: %v", err)
	}
	if msg1 == nil || msg1.ID == uuid.Nil {
		t.Fatal("Scenario 1: Expected valid message ID")
	}

	msgs, err := msgSvc.GetMessages(ctx, bob, conv.ID, 50, nil, nil)
	if err != nil {
		t.Fatalf("Scenario 1: GetMessages failed when not blocked: %v", err)
	}
	if len(msgs) == 0 {
		t.Errorf("Scenario 1: Expected at least 1 message, got 0")
	}

	// ─── Scenario 2: Sender Alice blocks Recipient Bob ─────────────────────────
	_, err = database.ExecContext(ctx, `
		INSERT INTO blocked_users (blocker_id, blocked_id) VALUES ($1, $2)
	`, alice, bob)
	if err != nil {
		t.Fatalf("Failed to block Bob: %v", err)
	}

	// Alice (blocker) cannot message Bob
	_, err = msgSvc.SendMessage(ctx, alice, conv.ID, msgInput)
	if !errors.Is(err, messaging.ErrUserBlocked) {
		t.Errorf("Scenario 2a: Blocker Alice sending to Bob must return ErrUserBlocked, got: %v", err)
	}

	// Bob (blocked) cannot message Alice
	_, err = msgSvc.SendMessage(ctx, bob, conv.ID, msgInput)
	if !errors.Is(err, messaging.ErrUserBlocked) {
		t.Errorf("Scenario 2b: Blocked Bob sending to Alice must return ErrUserBlocked, got: %v", err)
	}

	// GetOrCreateConversation must fail closed
	_, err = msgSvc.GetOrCreateConversation(ctx, alice, bob)
	if !errors.Is(err, messaging.ErrUserBlocked) {
		t.Errorf("Scenario 2c: GetOrCreateConversation must return ErrUserBlocked, got: %v", err)
	}

	// ─── Scenario 3: Recipient Bob blocks Sender Alice ─────────────────────────
	_, _ = database.ExecContext(ctx, `DELETE FROM blocked_users WHERE blocker_id = $1 AND blocked_id = $2`, alice, bob)
	_, err = database.ExecContext(ctx, `
		INSERT INTO blocked_users (blocker_id, blocked_id) VALUES ($1, $2)
	`, bob, alice)
	if err != nil {
		t.Fatalf("Failed to reverse block: %v", err)
	}

	// Alice sending to Bob (who blocked her) must fail
	_, err = msgSvc.SendMessage(ctx, alice, conv.ID, msgInput)
	if !errors.Is(err, messaging.ErrUserBlocked) {
		t.Errorf("Scenario 3a: Alice sending to blocker Bob must return ErrUserBlocked, got: %v", err)
	}

	// Clean up block
	_, _ = database.ExecContext(ctx, `DELETE FROM blocked_users WHERE blocker_id = $1 AND blocked_id = $2`, bob, alice)

	// ─── Scenario 4: Context Timeout / Cancelled during Block Check (Fail-Closed) ─
	// With a cancelled context, block check must fail closed and NEVER send message
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	_, err = msgSvc.SendMessage(canceledCtx, alice, conv.ID, msgInput)
	if err == nil {
		t.Errorf("Scenario 4: Canceled context must fail closed, but SendMessage succeeded!")
	}

	_, err = msgSvc.GetMessages(canceledCtx, alice, conv.ID, 50, nil, nil)
	if err == nil {
		t.Errorf("Scenario 4: Canceled context must fail closed, but GetMessages succeeded!")
	}

	_, err = msgSvc.GetOrCreateConversation(canceledCtx, alice, bob)
	if err == nil {
		t.Errorf("Scenario 4: Canceled context must fail closed, but GetOrCreateConversation succeeded!")
	}

	// ─── Scenario 5: Concurrent Block Creation and Message Sending ────────────
	charles := createUser("charles_blk")
	convAC, err := msgSvc.GetOrCreateConversation(ctx, alice, charles)
	if err != nil {
		t.Fatalf("Failed to create convAC: %v", err)
	}

	var wg sync.WaitGroup
	var sendErr error
	var sendSucceeded bool

	wg.Add(2)
	go func() {
		defer wg.Done()
		time.Sleep(1 * time.Millisecond)
		_, _ = database.ExecContext(ctx, `
			INSERT INTO blocked_users (blocker_id, blocked_id)
			VALUES ($1, $2) ON CONFLICT DO NOTHING
		`, charles, alice)
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			_, err := msgSvc.SendMessage(ctx, alice, convAC.ID, msgInput)
			if err != nil {
				sendErr = err
			} else {
				sendSucceeded = true
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	wg.Wait()

	// Once the block has landed, subsequent messages MUST fail with ErrUserBlocked
	_, finalErr := msgSvc.SendMessage(ctx, alice, convAC.ID, msgInput)
	if !errors.Is(finalErr, messaging.ErrUserBlocked) {
		t.Errorf("Scenario 5: Message after block committed must be ErrUserBlocked, got: %v", finalErr)
	}
	t.Logf("Concurrent test observed: sendSucceeded=%v, sendErr=%v, finalErr=%v", sendSucceeded, sendErr, finalErr)
}

func TestPhase2EIntegrityAudit(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)

	createUser := func(prefix string) uuid.UUID {
		uID := uuid.New()
		uname := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano()%1000000)
		_, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name)
			VALUES ($1, $2, $3, 'hash123', $4)
		`, uID, uname, uname+"@veza.test", uname)
		if err != nil {
			t.Fatalf("Failed to insert user %s: %v", prefix, err)
		}
		return uID
	}

	alice := createUser("alice_2e")
	bob := createUser("bob_2e")
	charlie := createUser("charlie_2e")

	t.Run("CreateGroup Empty Title Rejection", func(t *testing.T) {
		_, err := msgSvc.CreateGroupConversation(ctx, alice, "   ", []uuid.UUID{bob})
		if err == nil || err.Error() != "group title cannot be empty" {
			t.Fatalf("expected 'group title cannot be empty', got: %v", err)
		}
	})

	t.Run("CreateGroup Without Other Participants Rejection", func(t *testing.T) {
		_, err := msgSvc.CreateGroupConversation(ctx, alice, "Solo Group", []uuid.UUID{alice})
		if err == nil {
			t.Fatalf("expected error when creating group with no other participants, got nil")
		}
	})

	t.Run("CreateGroup Filters Blocked Participant", func(t *testing.T) {
		// Alice blocks Bob
		_, err := database.ExecContext(ctx, `
			INSERT INTO blocked_users (blocker_id, blocked_id)
			VALUES ($1, $2)
		`, alice, bob)
		if err != nil {
			t.Fatalf("failed to insert block: %v", err)
		}

		// Alice creates group with Bob and Charlie
		// Bob is blocked, so only Charlie should be added
		groupConv, err := msgSvc.CreateGroupConversation(ctx, alice, "Filtered Group", []uuid.UUID{bob, charlie})
		if err != nil {
			t.Fatalf("failed to create group: %v", err)
		}

		parts, err := msgSvc.GetConversationParticipants(ctx, groupConv.ID)
		if err != nil {
			t.Fatalf("failed to get participants: %v", err)
		}

		for _, p := range parts {
			if p == bob {
				t.Fatalf("blocked user Bob was included in the group conversation!")
			}
		}

		// Alice tries to create group where all other members are blocked
		_, err = msgSvc.CreateGroupConversation(ctx, alice, "All Blocked Group", []uuid.UUID{bob})
		if err == nil {
			t.Fatalf("expected error when all potential participants are blocked, got nil")
		}
	})

	t.Run("GetMessages Pagination Stable Tie-Breaker", func(t *testing.T) {
		conv, err := msgSvc.GetOrCreateConversation(ctx, alice, charlie)
		if err != nil {
			t.Fatalf("failed to create conversation: %v", err)
		}

		sameTime := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
		idA := uuid.New()
		idB := uuid.New()
		var id1, id2 uuid.UUID
		if idA.String() < idB.String() {
			id1, id2 = idA, idB
		} else {
			id1, id2 = idB, idA
		}

		_, err = database.ExecContext(ctx, `
			INSERT INTO messages (id, conversation_id, sender_id, recipient_id, is_encrypted, ciphertext, ephemeral_key, nonce, created_at)
			VALUES ($1, $3, $4, $5, TRUE, 'msg1', 'ephem', 'nonce', $6),
			       ($2, $3, $4, $5, TRUE, 'msg2', 'ephem', 'nonce', $6)
		`, id1, id2, conv.ID, alice, charlie, sameTime)
		if err != nil {
			t.Fatalf("failed to insert messages with identical timestamp: %v", err)
		}

		msgs, err := msgSvc.GetMessages(ctx, alice, conv.ID, 10, nil, nil)
		if err != nil {
			t.Fatalf("GetMessages failed: %v", err)
		}
		if len(msgs) < 2 {
			t.Fatalf("expected at least 2 messages, got %d", len(msgs))
		}

		// Because of ORDER BY created_at DESC, id DESC, id2 (larger UUID string) must precede id1
		found1, found2 := -1, -1
		for i, m := range msgs {
			if m.ID == id1 {
				found1 = i
			}
			if m.ID == id2 {
				found2 = i
			}
		}

		if found1 == -1 || found2 == -1 {
			t.Fatalf("did not find test messages in result: id1=%s, id2=%s", id1, id2)
		}
		if found2 > found1 {
			t.Fatalf("expected id2 (%s) to precede id1 (%s) under id DESC tie-breaker, got id2 at index %d, id1 at index %d", id2, id1, found2, found1)
		}
	})
}
