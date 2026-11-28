package messaging

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestTicketStore_Lifecycle(t *testing.T) {
	ts := NewTicketStore(100 * time.Millisecond)
	defer ts.Close()

	u1 := uuid.New()
	u2 := uuid.New()

	// 1. Create valid ticket for u1
	ticket1, err := ts.CreateTicket(u1)
	if err != nil {
		t.Fatalf("failed to create ticket: %v", err)
	}
	if len(ticket1) != 64 {
		t.Fatalf("expected 64 hex chars, got %d", len(ticket1))
	}

	// 2. Consume ticket successfully
	consumedUserID, err := ts.ConsumeTicket(ticket1)
	if err != nil {
		t.Fatalf("expected successful ticket consumption, got: %v", err)
	}
	if consumedUserID != u1 {
		t.Fatalf("expected user %s, got %s", u1, consumedUserID)
	}

	// 3. Replay attack: consuming the exact same ticket again MUST fail
	_, err = ts.ConsumeTicket(ticket1)
	if err != ErrTicketReplayed {
		t.Fatalf("expected ErrTicketReplayed on replay attempt, got: %v", err)
	}

	// 4. Invalid ticket
	_, err = ts.ConsumeTicket("invalid_ticket_hash_1234567890abcdef")
	if err != ErrTicketInvalid {
		t.Fatalf("expected ErrTicketInvalid for nonexistent ticket, got: %v", err)
	}

	// Empty ticket
	_, err = ts.ConsumeTicket("")
	if err != ErrTicketInvalid {
		t.Fatalf("expected ErrTicketInvalid for empty ticket, got: %v", err)
	}

	// 5. Expired ticket
	ticket2, err := ts.CreateTicket(u2)
	if err != nil {
		t.Fatalf("failed to create ticket: %v", err)
	}
	time.Sleep(120 * time.Millisecond) // wait for ticket to expire (TTL was 100ms)

	_, err = ts.ConsumeTicket(ticket2)
	if err != ErrTicketExpired {
		t.Fatalf("expected ErrTicketExpired, got: %v", err)
	}
}
