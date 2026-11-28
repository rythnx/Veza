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
	ErrTicketInvalid  = errors.New("invalid websocket ticket")
	ErrTicketExpired  = errors.New("websocket ticket expired")
	ErrTicketReplayed = errors.New("websocket ticket already consumed")
)

type ticketEntry struct {
	userID    uuid.UUID
	expiresAt time.Time
	consumed  bool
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
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	rawTicket := hex.EncodeToString(b)
	hash := hashTicket(rawTicket)

	ts.mu.Lock()
	defer ts.mu.Unlock()

	ts.tickets[hash] = ticketEntry{
		userID:    userID,
		expiresAt: time.Now().Add(ts.ttl),
		consumed:  false,
	}

	return rawTicket, nil
}

// ConsumeTicket validates and consumes a ticket. Returns the bound userID or an error.
// Fails if ticket is invalid, expired, or already consumed (replay protection).
func (ts *TicketStore) ConsumeTicket(rawTicket string) (uuid.UUID, error) {
	if rawTicket == "" {
		return uuid.Nil, ErrTicketInvalid
	}
	hash := hashTicket(rawTicket)

	ts.mu.Lock()
	defer ts.mu.Unlock()

	entry, exists := ts.tickets[hash]
	if !exists {
		return uuid.Nil, ErrTicketInvalid
	}

	if entry.consumed {
		return uuid.Nil, ErrTicketReplayed
	}

	if time.Now().After(entry.expiresAt) {
		delete(ts.tickets, hash)
		return uuid.Nil, ErrTicketExpired
	}

	// Mark as consumed immediately to prevent replay
	entry.consumed = true
	ts.tickets[hash] = entry

	return entry.userID, nil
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
