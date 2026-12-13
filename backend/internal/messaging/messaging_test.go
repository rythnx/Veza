package messaging

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestNormalizedPair(t *testing.T) {
	id1 := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	id2 := uuid.MustParse("00000000-0000-0000-0000-000000000002")

	// Order (id1, id2) -> should return (id1, id2)
	a, b := normalizedPair(id1, id2)
	if a != id1 || b != id2 {
		t.Errorf("expected (id1, id2), got (%v, %v)", a, b)
	}

	// Reverse order (id2, id1) -> must still return (id1, id2)
	a2, b2 := normalizedPair(id2, id1)
	if a2 != id1 || b2 != id2 {
		t.Errorf("reverse order expected (id1, id2), got (%v, %v)", a2, b2)
	}

	if ErrSelfConversation.Error() != "cannot create conversation with self" {
		t.Errorf("unexpected ErrSelfConversation: %v", ErrSelfConversation)
	}
}

func TestEncryptedMessageSerialization(t *testing.T) {
	msgID := uuid.New()
	convID := uuid.New()
	senderID := uuid.New()
	recipID := uuid.New()
	now := time.Now()

	msg := Message{
		ID:             msgID,
		ConversationID: convID,
		SenderID:       senderID,
		RecipientID:    &recipID,
		IsEncrypted:    true,
		Ciphertext:     "ciphertext_base64_sample",
		EphemeralKey:   "ephemeral_key_base64_sample",
		Nonce:          "nonce_base64_sample",
		CreatedAt:      now,
	}

	data, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal encrypted message failed: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("Unmarshal map failed: %v", err)
	}

	if parsed["is_encrypted"] != true {
		t.Errorf("expected is_encrypted = true, got %v", parsed["is_encrypted"])
	}
	if parsed["ciphertext"] != "ciphertext_base64_sample" {
		t.Errorf("expected ciphertext = 'ciphertext_base64_sample', got %v", parsed["ciphertext"])
	}
	if parsed["ephemeral_key"] != "ephemeral_key_base64_sample" {
		t.Errorf("expected ephemeral_key = 'ephemeral_key_base64_sample', got %v", parsed["ephemeral_key"])
	}
	if _, exists := parsed["body"]; exists {
		t.Errorf("expected body to be omitted when empty, got %v", parsed["body"])
	}
}

func TestValidateSendMessageInput(t *testing.T) {
	validEphemeral := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" // 32 bytes base64
	validNonce := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"                 // 24 bytes base64
	validCiphertext := "ZW5jcnlwdGVkX3BheWxvYWRfdGVzdA=="

	tests := []struct {
		name    string
		input   SendMessageInput
		wantErr error
	}{
		{
			name: "unencrypted plaintext rejected",
			input: SendMessageInput{
				Body:        "hello world",
				IsEncrypted: false,
			},
			wantErr: ErrUnencryptedNotAllowed,
		},
		{
			name: "encrypted with empty ciphertext rejected",
			input: SendMessageInput{
				IsEncrypted:  true,
				Ciphertext:   "",
				EphemeralKey: validEphemeral,
				Nonce:        validNonce,
			},
			wantErr: ErrUnencryptedNotAllowed,
		},
		{
			name: "oversized ciphertext rejected",
			input: SendMessageInput{
				IsEncrypted:  true,
				Ciphertext:   string(make([]byte, 350001)),
				EphemeralKey: validEphemeral,
				Nonce:        validNonce,
			},
			wantErr: ErrInvalidCiphertext,
		},
		{
			name: "invalid ephemeral key length rejected",
			input: SendMessageInput{
				IsEncrypted:  true,
				Ciphertext:   validCiphertext,
				EphemeralKey: "dG9vX3Nob3J0",
				Nonce:        validNonce,
			},
			wantErr: ErrInvalidEphemeralKey,
		},
		{
			name: "invalid nonce length rejected",
			input: SendMessageInput{
				IsEncrypted:  true,
				Ciphertext:   validCiphertext,
				EphemeralKey: validEphemeral,
				Nonce:        "dG9vX3Nob3J0",
			},
			wantErr: ErrInvalidNonce,
		},
		{
			name: "view-once without attachments rejected",
			input: SendMessageInput{
				IsEncrypted:  true,
				Ciphertext:   validCiphertext,
				EphemeralKey: validEphemeral,
				Nonce:        validNonce,
				IsViewOnce:   true,
			},
			wantErr: ErrInvalidViewOnceAttachment,
		},
		{
			name: "valid encrypted message accepted",
			input: SendMessageInput{
				IsEncrypted:  true,
				Ciphertext:   validCiphertext,
				EphemeralKey: validEphemeral,
				Nonce:        validNonce,
			},
			wantErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSendMessageInput(tt.input)
			if err != tt.wantErr {
				t.Errorf("ValidateSendMessageInput() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestEventMessageReadSerialization(t *testing.T) {
	convID := uuid.New()
	callerID := uuid.New()

	evt := Event{
		Type: EventMessageRead,
		Payload: map[string]any{
			"conversation_id": convID,
			"read_by":         callerID,
		},
	}

	data, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("Marshal event failed: %v", err)
	}

	var parsed struct {
		Type    EventType `json:"type"`
		Payload struct {
			ConversationID uuid.UUID `json:"conversation_id"`
			ReadBy         uuid.UUID `json:"read_by"`
		} `json:"payload"`
	}

	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("Unmarshal event failed: %v", err)
	}

	if parsed.Type != EventMessageRead {
		t.Errorf("expected EventMessageRead, got %v", parsed.Type)
	}
	if parsed.Payload.ConversationID != convID {
		t.Errorf("expected convID %v, got %v", convID, parsed.Payload.ConversationID)
	}
	if parsed.Payload.ReadBy != callerID {
		t.Errorf("expected read_by %v, got %v", callerID, parsed.Payload.ReadBy)
	}
}

func TestHubRegisterUnregister(t *testing.T) {
	hub := NewHub()
	uid := uuid.New()

	client := &Client{
		hub:    hub,
		userID: uid,
		send:   make(chan []byte, 10),
	}

	hub.Register(client)
	if len(hub.clients[uid]) != 1 {
		t.Fatalf("expected 1 client registered, got %d", len(hub.clients[uid]))
	}

	hub.SendToUser(uid, Event{
		Type:    EventTypingStarted,
		Payload: map[string]string{"user_id": uid.String()},
	})

	select {
	case msg := <-client.send:
		var evt Event
		if err := json.Unmarshal(msg, &evt); err != nil {
			t.Fatalf("failed to unmarshal sent event: %v", err)
		}
		if evt.Type != EventTypingStarted {
			t.Errorf("expected EventTypingStarted, got %v", evt.Type)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for event on client.send")
	}

	hub.Unregister(client)
	if len(hub.clients[uid]) != 0 {
		t.Fatalf("expected 0 clients after unregister, got %d", len(hub.clients[uid]))
	}
}

func TestHubMaxConnectionsPerUser(t *testing.T) {
	hub := NewHub()
	uid := uuid.New()

	for i := 0; i < 5; i++ {
		c := &Client{
			hub:    hub,
			userID: uid,
			send:   make(chan []byte, 10),
		}
		if !hub.Register(c) {
			t.Fatalf("expected client %d to be registered successfully", i+1)
		}
	}

	// 6th connection must be rejected
	c6 := &Client{
		hub:    hub,
		userID: uid,
		send:   make(chan []byte, 10),
	}
	if hub.Register(c6) {
		t.Fatal("expected 6th client registration to be rejected")
	}
}

func TestHubDisconnectUser(t *testing.T) {
	hub := NewHub()
	uid := uuid.New()

	c1 := &Client{hub: hub, userID: uid, send: make(chan []byte, 10)}
	c2 := &Client{hub: hub, userID: uid, send: make(chan []byte, 10)}

	hub.Register(c1)
	hub.Register(c2)

	if len(hub.clients[uid]) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(hub.clients[uid]))
	}

	hub.DisconnectUser(uid)

	if _, ok := hub.clients[uid]; ok {
		t.Fatalf("expected user to be completely removed from hub after DisconnectUser")
	}

	// Verify send channel was closed
	select {
	case _, ok := <-c1.send:
		if ok {
			t.Fatal("expected c1.send to be closed")
		}
	default:
		t.Fatal("expected c1.send to be closed (readable)")
	}
}

func TestEventRateLimiter(t *testing.T) {
	limiter := newEventRateLimiter(3, time.Second)

	for i := 0; i < 3; i++ {
		if !limiter.Allow() {
			t.Fatalf("expected event %d to be allowed under capacity", i+1)
		}
	}

	// 4th event immediate should be rejected
	if limiter.Allow() {
		t.Fatal("expected 4th event to be throttled")
	}
}

func TestHubParticipantCache(t *testing.T) {
	hub := NewHub()
	convID := uuid.New()
	p1 := uuid.New()
	p2 := uuid.New()

	resolverCalls := 0
	hub.SetParticipantResolver(func(ctx context.Context, id uuid.UUID) ([]uuid.UUID, error) {
		resolverCalls++
		return []uuid.UUID{p1, p2}, nil
	})

	// Call 1: uncached, should call resolver
	parts1, err := hub.GetParticipants(t.Context(), convID)
	if err != nil {
		t.Fatalf("first GetParticipants failed: %v", err)
	}
	if len(parts1) != 2 || resolverCalls != 1 {
		t.Fatalf("expected 1 resolver call, got %d", resolverCalls)
	}

	// Call 2: cached, should not call resolver again
	parts2, err := hub.GetParticipants(t.Context(), convID)
	if err != nil {
		t.Fatalf("second GetParticipants failed: %v", err)
	}
	if len(parts2) != 2 || resolverCalls != 1 {
		t.Fatalf("expected cache hit (1 resolver call), got %d calls", resolverCalls)
	}

	// Call 3: Invalidate cache, should re-query resolver immediately
	p3 := uuid.New()
	hub.SetParticipantResolver(func(ctx context.Context, id uuid.UUID) ([]uuid.UUID, error) {
		resolverCalls++
		return []uuid.UUID{p1, p2, p3}, nil
	})
	hub.InvalidateParticipantCache(convID)

	parts3, err := hub.GetParticipants(t.Context(), convID)
	if err != nil {
		t.Fatalf("third GetParticipants failed: %v", err)
	}
	if len(parts3) != 3 || resolverCalls != 2 {
		t.Fatalf("expected cache invalidation to trigger resolver call 2, got %d calls and len %d", resolverCalls, len(parts3))
	}
}

func TestHubParticipantCacheConcurrentRace(t *testing.T) {
	hub := NewHub()
	convID := uuid.New()
	p1 := uuid.New()

	hub.SetParticipantResolver(func(ctx context.Context, id uuid.UUID) ([]uuid.UUID, error) {
		return []uuid.UUID{p1}, nil
	})

	done := make(chan struct{})
	// Concurrent readers and invalidators
	for i := 0; i < 20; i++ {
		go func() {
			for {
				select {
				case <-done:
					return
				default:
					_, _ = hub.GetParticipants(context.Background(), convID)
				}
			}
		}()
		go func() {
			for {
				select {
				case <-done:
					return
				default:
					hub.InvalidateParticipantCache(convID)
				}
			}
		}()
	}

	time.Sleep(100 * time.Millisecond)
	close(done)
}

func TestGroupMessagingConstantsAndErrors(t *testing.T) {
	// Verify error messages
	if ErrNotGroup.Error() != "conversation is not a group" {
		t.Errorf("unexpected ErrNotGroup: %v", ErrNotGroup)
	}
	if ErrUnauthorizedAction.Error() != "insufficient permissions for this action" {
		t.Errorf("unexpected ErrUnauthorizedAction: %v", ErrUnauthorizedAction)
	}
	if ErrGroupFull.Error() != "group has reached maximum capacity" {
		t.Errorf("unexpected ErrGroupFull: %v", ErrGroupFull)
	}
	if ErrCannotRemoveOwner.Error() != "group owner cannot be removed" {
		t.Errorf("unexpected ErrCannotRemoveOwner: %v", ErrCannotRemoveOwner)
	}
	if ErrInvalidRole.Error() != "invalid participant role" {
		t.Errorf("unexpected ErrInvalidRole: %v", ErrInvalidRole)
	}

	// Verify WebSocket event types
	expectedEvents := map[string]EventType{
		"EventGroupMemberAdded":   EventGroupMemberAdded,
		"EventGroupMemberRemoved": EventGroupMemberRemoved,
		"EventGroupMemberLeft":    EventGroupMemberLeft,
		"EventGroupUpdated":       EventGroupUpdated,
		"EventGroupRoleUpdated":   EventGroupRoleUpdated,
		"EventGroupMemberJoined":  EventGroupMemberJoined,
	}

	for name, val := range expectedEvents {
		if val == "" {
			t.Errorf("empty event constant for %s", name)
		}
	}

	// Verify GroupMember serialization
	mem := GroupMember{
		ID:          uuid.New(),
		Username:    "charlie",
		DisplayName: "Charlie",
		Role:        "admin",
		JoinedAt:    time.Now(),
	}

	data, err := json.Marshal(mem)
	if err != nil {
		t.Fatalf("failed to marshal GroupMember: %v", err)
	}

	var parsed GroupMember
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("failed to unmarshal GroupMember: %v", err)
	}
	if parsed.Username != "charlie" || parsed.Role != "admin" {
		t.Fatalf("unexpected unmarshaled member: %+v", parsed)
	}
}

func TestM17RealtimeEventsConstantsAndPayloads(t *testing.T) {
	// Verify all M-17 EventType constants match canonical WebSocket protocol contracts
	expectedTypes := map[EventType]string{
		EventReactionAdded:      "message.reaction_added",
		EventReactionRemoved:    "message.reaction_removed",
		EventPinnedUpdated:      "conversation.pinned_updated",
		EventViewOnceConsumed:   "message.view_once_consumed",
		EventGroupMemberAdded:   "group.member_added",
		EventGroupMemberRemoved: "group.member_removed",
		EventGroupMemberLeft:    "group.member_left",
		EventGroupUpdated:       "group.updated",
		EventGroupRoleUpdated:   "group.role_updated",
		EventGroupMemberJoined:  "group.member_joined",
	}

	for evtType, expectedStr := range expectedTypes {
		if string(evtType) != expectedStr {
			t.Errorf("expected EventType %s, got %s", expectedStr, evtType)
		}
	}

	// Verify Event JSON serialization roundtrip for all M-17 payload types
	convID := uuid.New()
	msgID := uuid.New()
	userID := uuid.New()

	tests := []struct {
		name    string
		evtType EventType
		payload any
	}{
		{
			name:    "Reaction Added",
			evtType: EventReactionAdded,
			payload: map[string]any{
				"conversation_id": convID,
				"message_id":      msgID,
				"user_id":         userID,
				"reaction":        "🔥",
			},
		},
		{
			name:    "Reaction Removed",
			evtType: EventReactionRemoved,
			payload: map[string]any{
				"conversation_id": convID,
				"message_id":      msgID,
				"user_id":         userID,
				"reaction":        "🔥",
			},
		},
		{
			name:    "Pinned Updated (pinned)",
			evtType: EventPinnedUpdated,
			payload: map[string]any{
				"conversation_id": convID,
				"message_id":      msgID,
				"action":          "pinned",
				"pinned_by":       userID,
			},
		},
		{
			name:    "Pinned Updated (unpinned)",
			evtType: EventPinnedUpdated,
			payload: map[string]any{
				"conversation_id": convID,
				"message_id":      msgID,
				"action":          "unpinned",
			},
		},
		{
			name:    "View Once Consumed",
			evtType: EventViewOnceConsumed,
			payload: map[string]any{
				"file_id":         uuid.New(),
				"conversation_id": convID,
				"consumed_by":     userID,
			},
		},
		{
			name:    "Group Member Added",
			evtType: EventGroupMemberAdded,
			payload: map[string]any{
				"conversation_id": convID,
				"members": []GroupMember{
					{
						ID:          userID,
						Username:    "alice",
						DisplayName: "Alice",
						Role:        "member",
						JoinedAt:    time.Now(),
					},
				},
				"added_by": uuid.New(),
			},
		},
		{
			name:    "Group Role Updated",
			evtType: EventGroupRoleUpdated,
			payload: map[string]any{
				"conversation_id": convID,
				"user_id":         userID,
				"role":            "admin",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			evt := Event{
				Type:    tc.evtType,
				Payload: tc.payload,
			}
			data, err := json.Marshal(evt)
			if err != nil {
				t.Fatalf("failed to marshal %s: %v", tc.name, err)
			}
			var parsed struct {
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			}
			if err := json.Unmarshal(data, &parsed); err != nil {
				t.Fatalf("failed to unmarshal envelope for %s: %v", tc.name, err)
			}
			if parsed.Type != string(tc.evtType) {
				t.Errorf("type mismatch: expected %s, got %s", tc.evtType, parsed.Type)
			}
			if len(parsed.Payload) == 0 {
				t.Errorf("empty payload in marshaled JSON for %s", tc.name)
			}
		})
	}
}

func TestHubSendToUsersScopingAndIsolation(t *testing.T) {
	hub := NewHub()
	aliceID := uuid.New()
	bobID := uuid.New()
	eveID := uuid.New()

	aliceClient := &Client{hub: hub, userID: aliceID, send: make(chan []byte, 10)}
	bobClient := &Client{hub: hub, userID: bobID, send: make(chan []byte, 10)}
	eveClient := &Client{hub: hub, userID: eveID, send: make(chan []byte, 10)}

	if !hub.Register(aliceClient) || !hub.Register(bobClient) || !hub.Register(eveClient) {
		t.Fatal("failed to register test clients")
	}

	convID := uuid.New()
	msgID := uuid.New()

	// 1. Broadcast strictly to Alice and Bob (conversation participants)
	hub.SendToUsers([]uuid.UUID{aliceID, bobID}, Event{
		Type: EventReactionAdded,
		Payload: map[string]any{
			"conversation_id": convID,
			"message_id":      msgID,
			"user_id":         aliceID,
			"reaction":        "🎉",
		},
	})

	// Verify Alice received the event
	select {
	case msg := <-aliceClient.send:
		var evt Event
		if err := json.Unmarshal(msg, &evt); err != nil {
			t.Fatalf("failed to unmarshal Alice's event: %v", err)
		}
		if evt.Type != EventReactionAdded {
			t.Fatalf("expected EventReactionAdded for Alice, got %v", evt.Type)
		}
	default:
		t.Fatal("expected Alice to receive EventReactionAdded")
	}

	// Verify Bob received the event
	select {
	case msg := <-bobClient.send:
		var evt Event
		if err := json.Unmarshal(msg, &evt); err != nil {
			t.Fatalf("failed to unmarshal Bob's event: %v", err)
		}
		if evt.Type != EventReactionAdded {
			t.Fatalf("expected EventReactionAdded for Bob, got %v", evt.Type)
		}
	default:
		t.Fatal("expected Bob to receive EventReactionAdded")
	}

	// Verify Eve (non-participant) received zero events
	select {
	case msg := <-eveClient.send:
		t.Fatalf("privacy violation: Eve received event for conversation she is not in: %s", string(msg))
	default:
		// Clean isolation verified
	}

	// 2. Disconnection handling: Unregister Bob and broadcast another event
	hub.Unregister(bobClient)

	hub.SendToUsers([]uuid.UUID{aliceID, bobID}, Event{
		Type: EventPinnedUpdated,
		Payload: map[string]any{
			"conversation_id": convID,
			"message_id":      msgID,
			"action":          "pinned",
		},
	})

	// Alice receives it
	select {
	case msg := <-aliceClient.send:
		var evt Event
		if err := json.Unmarshal(msg, &evt); err != nil {
			t.Fatalf("failed to unmarshal Alice's pin event: %v", err)
		}
		if evt.Type != EventPinnedUpdated {
			t.Fatalf("expected EventPinnedUpdated for Alice, got %v", evt.Type)
		}
	default:
		t.Fatal("expected Alice to receive EventPinnedUpdated")
	}

	// Bob is disconnected: verify channel has no new events (and is closed)
	select {
	case msg, ok := <-bobClient.send:
		if ok {
			t.Fatalf("unexpected message delivered to disconnected client: %s", string(msg))
		}
		// ok == false confirms channel was safely closed on unregister (no lingering open connections)
	default:
		// Correct: process-local hub drops delivery to offline clients (no persistent queue)
	}

	// Eve still received nothing
	select {
	case msg := <-eveClient.send:
		t.Fatalf("unexpected message delivered to Eve: %s", string(msg))
	default:
	}
}

func TestDualRoleEventEmissionOnOwnerTransferPayloadValidation(t *testing.T) {
	convID := uuid.New()
	callerID := uuid.New()
	targetID := uuid.New()

	// Promotion event for new owner
	targetEvt := Event{
		Type: EventGroupRoleUpdated,
		Payload: map[string]any{
			"conversation_id": convID,
			"user_id":         targetID,
			"role":            "owner",
		},
	}
	targetBytes, err := json.Marshal(targetEvt)
	if err != nil {
		t.Fatalf("failed to marshal target promotion event: %v", err)
	}

	// Demotion event for former owner (demoted to admin)
	callerEvt := Event{
		Type: EventGroupRoleUpdated,
		Payload: map[string]any{
			"conversation_id": convID,
			"user_id":         callerID,
			"role":            "admin",
		},
	}
	callerBytes, err := json.Marshal(callerEvt)
	if err != nil {
		t.Fatalf("failed to marshal caller demotion event: %v", err)
	}

	var parsedTarget, parsedCaller struct {
		Type    string `json:"type"`
		Payload struct {
			ConversationID uuid.UUID `json:"conversation_id"`
			UserID         uuid.UUID `json:"user_id"`
			Role           string    `json:"role"`
		} `json:"payload"`
	}

	if err := json.Unmarshal(targetBytes, &parsedTarget); err != nil {
		t.Fatalf("failed to unmarshal target promotion: %v", err)
	}
	if parsedTarget.Type != "group.role_updated" || parsedTarget.Payload.Role != "owner" || parsedTarget.Payload.UserID != targetID {
		t.Fatalf("unexpected target promotion payload: %+v", parsedTarget)
	}

	if err := json.Unmarshal(callerBytes, &parsedCaller); err != nil {
		t.Fatalf("failed to unmarshal caller demotion: %v", err)
	}
	if parsedCaller.Type != "group.role_updated" || parsedCaller.Payload.Role != "admin" || parsedCaller.Payload.UserID != callerID {
		t.Fatalf("unexpected caller demotion payload: %+v", parsedCaller)
	}
}
