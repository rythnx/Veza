package messaging

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
)

var (
	ErrTicketInvalid       = errors.New("invalid websocket ticket")
	ErrTicketExpired       = errors.New("websocket ticket expired")
	ErrTicketReplayed      = errors.New("websocket ticket already consumed")
	ErrTicketStoreCapacity = errors.New("websocket ticket store capacity reached")
)

const maxTickets = 50000

// TicketClaims holds the identity and session metadata bound to a WebSocket ticket.
type TicketClaims struct {
	UserID           uuid.UUID
	SessionID        uuid.UUID
	SessionExpiresAt time.Time
}

type ticketEntry struct {
	userID           uuid.UUID
	sessionID        uuid.UUID
	sessionExpiresAt time.Time
	expiresAt        time.Time
	consumed         bool
}

// TicketStore manages single-use, short-lived WebSocket authentication tickets.
type TicketStore struct {
	mu          sync.Mutex
	tickets     map[string]ticketEntry // key: sha256(raw_ticket)
	ttl         time.Duration
	stopCleanup chan struct{}
}

// NewTicketStore creates a TicketStore with the given ticket TTL.
func NewTicketStore(ttl time.Duration) *TicketStore {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	ts := &TicketStore{
		tickets:     make(map[string]ticketEntry),
		ttl:         ttl,
		stopCleanup: make(chan struct{}),
	}

	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ts.purgeExpired()
			case <-ts.stopCleanup:
				return
			}
		}
	}()

	return ts
}

// Close stops background maintenance routines.
func (ts *TicketStore) Close() {
	select {
	case <-ts.stopCleanup:
	default:
		close(ts.stopCleanup)
	}
}

// CreateTicket generates a cryptographically secure single-use ticket for userID.
func (ts *TicketStore) CreateTicket(userID uuid.UUID) (string, error) {
	return ts.CreateSessionTicket(userID, uuid.Nil, time.Time{})
}

// CreateSessionTicket generates a cryptographically secure single-use ticket bound to userID,
// sessionID, and the parent session expiration timestamp.
func (ts *TicketStore) CreateSessionTicket(userID, sessionID uuid.UUID, sessionExpiresAt time.Time) (string, error) {
	if userID == uuid.Nil {
		return "", ErrTicketInvalid
	}
	now := time.Now()
	if !sessionExpiresAt.IsZero() && !now.Before(sessionExpiresAt) {
		return "", ErrTicketExpired
	}

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	rawTicket := hex.EncodeToString(b)
	hash := hashTicket(rawTicket)

	exp := now.Add(ts.ttl)
	if !sessionExpiresAt.IsZero() && sessionExpiresAt.Before(exp) {
		exp = sessionExpiresAt
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()

	if len(ts.tickets) >= maxTickets {
		for k, v := range ts.tickets {
			if now.After(v.expiresAt) || v.consumed {
				delete(ts.tickets, k)
			}
		}
		if len(ts.tickets) >= maxTickets {
			return "", ErrTicketStoreCapacity
		}
	}

	ts.tickets[hash] = ticketEntry{
		userID:           userID,
		sessionID:        sessionID,
		sessionExpiresAt: sessionExpiresAt,
		expiresAt:        exp,
		consumed:         false,
	}

	return rawTicket, nil
}

// ConsumeTicket validates and consumes a ticket. Returns the bound userID or an error.
// Fails if ticket is invalid, expired, or already consumed (replay protection).
func (ts *TicketStore) ConsumeTicket(rawTicket string) (uuid.UUID, error) {
	claims, err := ts.ConsumeSessionTicket(rawTicket)
	if err != nil {
		return uuid.Nil, err
	}
	return claims.UserID, nil
}

// ConsumeSessionTicket validates and consumes a ticket, returning all bound TicketClaims.
// Fails if ticket is invalid, expired (or its bound session has expired), or already consumed.
func (ts *TicketStore) ConsumeSessionTicket(rawTicket string) (TicketClaims, error) {
	if rawTicket == "" {
		return TicketClaims{}, ErrTicketInvalid
	}
	hash := hashTicket(rawTicket)

	ts.mu.Lock()
	defer ts.mu.Unlock()

	entry, exists := ts.tickets[hash]
	if !exists {
		return TicketClaims{}, ErrTicketInvalid
	}

	if entry.consumed {
		return TicketClaims{}, ErrTicketReplayed
	}

	now := time.Now()
	if now.After(entry.expiresAt) || (!entry.sessionExpiresAt.IsZero() && !now.Before(entry.sessionExpiresAt)) {
		delete(ts.tickets, hash)
		return TicketClaims{}, ErrTicketExpired
	}

	// Mark as consumed immediately to prevent replay
	entry.consumed = true
	ts.tickets[hash] = entry

	return TicketClaims{
		UserID:           entry.userID,
		SessionID:        entry.sessionID,
		SessionExpiresAt: entry.sessionExpiresAt,
	}, nil
}

// RevokeTicketsForSession invalidates any outstanding unconsumed tickets bound to sessionID.
func (ts *TicketStore) RevokeTicketsForSession(sessionID uuid.UUID) {
	if ts == nil || sessionID == uuid.Nil {
		return
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for k, v := range ts.tickets {
		if !v.consumed && v.sessionID == sessionID {
			delete(ts.tickets, k)
		}
	}
}

// RevokeTicketsForUser invalidates all outstanding unconsumed tickets issued to userID.
func (ts *TicketStore) RevokeTicketsForUser(userID uuid.UUID) {
	if ts == nil || userID == uuid.Nil {
		return
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for k, v := range ts.tickets {
		if !v.consumed && v.userID == userID {
			delete(ts.tickets, k)
		}
	}
}

// RevokeAllTickets invalidates all unconsumed tickets in the store.
func (ts *TicketStore) RevokeAllTickets() {
	if ts == nil {
		return
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for k, v := range ts.tickets {
		if !v.consumed {
			delete(ts.tickets, k)
		}
	}
}

func (ts *TicketStore) purgeExpired() {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	now := time.Now()
	for k, v := range ts.tickets {
		if now.After(v.expiresAt) {
			delete(ts.tickets, k)
		}
	}
}

func hashTicket(rawTicket string) string {
	sum := sha256.Sum256([]byte(rawTicket))
	return hex.EncodeToString(sum[:])
}
