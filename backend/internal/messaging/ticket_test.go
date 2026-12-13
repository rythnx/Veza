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

func TestTicketStore_SessionBindingAndSelectiveRevocation(t *testing.T) {
	ts := NewTicketStore(5 * time.Second)
	defer ts.Close()

	u1 := uuid.New()
	s1 := uuid.New()
	s2 := uuid.New()
	exp := time.Now().Add(time.Minute)

	// Session 1 gets two tickets, Session 2 gets one ticket for the same user.
	t1a, err := ts.CreateSessionTicket(u1, s1, exp)
	if err != nil {
		t.Fatalf("create s1 ticket a: %v", err)
	}
	t1b, err := ts.CreateSessionTicket(u1, s1, exp)
	if err != nil {
		t.Fatalf("create s1 ticket b: %v", err)
	}
	t2, err := ts.CreateSessionTicket(u1, s2, exp)
	if err != nil {
		t.Fatalf("create s2 ticket: %v", err)
	}

	// Revoking session 1 must invalidate both unconsumed tickets for session 1,
	// while preserving session 2's ticket.
	ts.RevokeTicketsForSession(s1)

	if _, err := ts.ConsumeSessionTicket(t1a); err != ErrTicketInvalid {
		t.Fatalf("expected ErrTicketInvalid for revoked s1 ticket a, got: %v", err)
	}
	if _, err := ts.ConsumeSessionTicket(t1b); err != ErrTicketInvalid {
		t.Fatalf("expected ErrTicketInvalid for revoked s1 ticket b, got: %v", err)
	}

	claims, err := ts.ConsumeSessionTicket(t2)
	if err != nil {
		t.Fatalf("expected s2 ticket to remain valid after revoking s1, got: %v", err)
	}
	if claims.UserID != u1 || claims.SessionID != s2 {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Ticket must fail immediately if bound session is already expired.
	if _, err := ts.CreateSessionTicket(u1, s2, time.Now().Add(-time.Second)); err != ErrTicketExpired {
		t.Fatalf("expected ErrTicketExpired when creating ticket for expired session, got: %v", err)
	}

	// Ticket issued shortly before session expires must become invalid once session expires.
	shortT, err := ts.CreateSessionTicket(u1, s2, time.Now().Add(60*time.Millisecond))
	if err != nil {
		t.Fatalf("create short ticket: %v", err)
	}
	time.Sleep(90 * time.Millisecond)
	if _, err := ts.ConsumeSessionTicket(shortT); err != ErrTicketExpired {
		t.Fatalf("expected ErrTicketExpired after session expiry, got: %v", err)
	}

	// User-wide revocation clears any unconsumed tickets for all sessions of that user.
	tUser, err := ts.CreateSessionTicket(u1, s2, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatalf("create user ticket: %v", err)
	}
	ts.RevokeTicketsForUser(u1)
	if _, err := ts.ConsumeSessionTicket(tUser); err != ErrTicketInvalid {
		t.Fatalf("expected ErrTicketInvalid after RevokeTicketsForUser, got: %v", err)
	}
}
