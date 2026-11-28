// Package messaging — WebSocket hub for real-time event delivery.
package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

// EventType labels WebSocket events sent to the client.
type EventType string

const (
	EventMessageCreated       EventType = "message.created"
	EventMessageRead          EventType = "message.read"
	EventMessageUpdated       EventType = "message.updated"
	EventMessageEdited        EventType = "message.edited"
	EventMessageDeleted       EventType = "message.deleted"
	EventReactionAdded        EventType = "message.reaction_added"
	EventReactionRemoved      EventType = "message.reaction_removed"
	EventPinnedUpdated        EventType = "conversation.pinned_updated"
	EventSettingsUpdated      EventType = "conversation.settings_updated"
	EventViewOnceConsumed     EventType = "message.view_once_consumed"
	EventConversationArchived EventType = "conversation.archived_updated"
	EventConversationDeleted  EventType = "conversation.deleted"
	EventTypingStarted        EventType = "typing.started"
	EventTypingStopped        EventType = "typing.stopped"
	EventPresence             EventType = "presence.updated"
	EventGroupMemberAdded     EventType = "group.member_added"
	EventGroupMemberRemoved   EventType = "group.member_removed"
	EventGroupMemberLeft      EventType = "group.member_left"
	EventGroupUpdated         EventType = "group.updated"
	EventGroupRoleUpdated     EventType = "group.role_updated"
	EventGroupMemberJoined    EventType = "group.member_joined"
)

// Event is the envelope for all WebSocket messages.
type Event struct {
	Type    EventType `json:"type"`
	Payload any       `json:"payload"`
}

// Client represents a connected WebSocket user.
type Client struct {
	userID    uuid.UUID
	conn      *websocket.Conn
	send      chan []byte
	hub       *Hub
	closeOnce sync.Once
	rateLimit *EventRateLimiter
}

func (c *Client) closeSend() {
	c.closeOnce.Do(func() {
		close(c.send)
	})
}

// EventRateLimiter implements a token bucket rate limiter for incoming WebSocket messages.
type EventRateLimiter struct {
	mu       sync.Mutex
	tokens   float64
	capacity float64
	rate     float64
	last     time.Time
}

func newEventRateLimiter(capacity float64, per time.Duration) *EventRateLimiter {
	rate := capacity / per.Seconds()
	return &EventRateLimiter{
		tokens:   capacity,
		capacity: capacity,
		rate:     rate,
		last:     time.Now(),
	}
}

func (l *EventRateLimiter) Allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(l.last).Seconds()
	l.last = now

	l.tokens += elapsed * l.rate
	if l.tokens > l.capacity {
		l.tokens = l.capacity
	}

	if l.tokens >= 1.0 {
		l.tokens -= 1.0
		return true
	}
	return false
}

type participantCacheEntry struct {
	participants []uuid.UUID
	expiresAt    time.Time
}

// ParticipantResolverFunc resolves the participant user IDs for a conversation.
type ParticipantResolverFunc func(ctx context.Context, convID uuid.UUID) ([]uuid.UUID, error)

// Hub manages connected WebSocket clients and routes events.
type Hub struct {
	mu               sync.RWMutex
	clients          map[uuid.UUID]map[*Client]struct{} // userID → clients
	resolver         ParticipantResolverFunc
	participantMu    sync.RWMutex
	participantCache map[uuid.UUID]participantCacheEntry
}

// NewHub creates a WebSocket hub.
func NewHub() *Hub {
	return &Hub{
		clients:          make(map[uuid.UUID]map[*Client]struct{}),
		participantCache: make(map[uuid.UUID]participantCacheEntry),
	}
}

// SetParticipantResolver registers a conversation participant resolver callback.
func (h *Hub) SetParticipantResolver(fn ParticipantResolverFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.resolver = fn
}

// Register adds a client to the hub. Enforces maximum 5 concurrent connections per user.
func (h *Hub) Register(c *Client) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if set := h.clients[c.userID]; len(set) >= 5 {
		return false
	}
	if h.clients[c.userID] == nil {
		h.clients[c.userID] = make(map[*Client]struct{})
	}
	h.clients[c.userID][c] = struct{}{}
	return true
}

// Unregister removes a client from the hub and closes its send channel safely.
func (h *Hub) Unregister(c *Client) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if set, ok := h.clients[c.userID]; ok {
		if _, found := set[c]; found {
			delete(set, c)
			c.closeSend()
			if len(set) == 0 {
				delete(h.clients, c.userID)
			}
		}
	}
}

// DisconnectUser terminates all active WebSocket connections for the user and removes them from the hub.
func (h *Hub) DisconnectUser(userID uuid.UUID) {
	h.mu.Lock()
	clients, ok := h.clients[userID]
	if !ok {
		h.mu.Unlock()
		return
	}
	delete(h.clients, userID)
	h.mu.Unlock()

	for c := range clients {
		c.closeSend()
		if c.conn != nil {
			c.conn.Close()
		}
	}
}

// GetParticipants retrieves conversation participants, utilizing an in-memory cache
// with 5-minute TTL to prevent database query exhaustion on typing events.
func (h *Hub) GetParticipants(ctx context.Context, convID uuid.UUID) ([]uuid.UUID, error) {
	h.participantMu.RLock()
	entry, ok := h.participantCache[convID]
	h.participantMu.RUnlock()
	if ok && time.Now().Before(entry.expiresAt) {
		return entry.participants, nil
	}

	h.mu.RLock()
	resolver := h.resolver
	h.mu.RUnlock()
	if resolver == nil {
		return nil, errors.New("no participant resolver configured")
	}

	participants, err := resolver(ctx, convID)
	if err != nil {
		return nil, err
	}

	h.participantMu.Lock()
	h.participantCache[convID] = participantCacheEntry{
		participants: participants,
		expiresAt:    time.Now().Add(5 * time.Minute),
	}
	h.participantMu.Unlock()

	return participants, nil
}

// InvalidateParticipantCache explicitly purges the cached participant list for a conversation
// immediately upon membership mutations (join, add, remove, leave, role change) to prevent
// stale access or unauthorized event delivery.
func (h *Hub) InvalidateParticipantCache(convID uuid.UUID) {
	if h == nil {
		return
	}
	h.participantMu.Lock()
	delete(h.participantCache, convID)
	h.participantMu.Unlock()
}

// SendToUser delivers an event to all connections for a specific user.
func (h *Hub) SendToUser(userID uuid.UUID, evt Event) {
	data, err := json.Marshal(evt)
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients[userID] {
		select {
		case c.send <- data:
		default:
			// Buffer full (slow consumer) — teardown connection asynchronously
			if c.conn != nil {
				go c.conn.Close()
			}
		}
	}
}

// BroadcastToConversation delivers an event to both conversation participants.
func (h *Hub) BroadcastToConversation(convID uuid.UUID, evt Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if participants, err := h.GetParticipants(ctx, convID); err == nil {
		h.SendToUsers(participants, evt)
	}
}

// SendToUsers delivers an event to multiple user IDs.
func (h *Hub) SendToUsers(userIDs []uuid.UUID, evt Event) {
	data, err := json.Marshal(evt)
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, uid := range userIDs {
		for c := range h.clients[uid] {
			select {
			case c.send <- data:
			default:
				// Buffer full (slow consumer) — teardown connection asynchronously
				if c.conn != nil {
					go c.conn.Close()
				}
			}
		}
	}
}

// NewClient creates a WebSocket client and starts its read/write pumps.
func NewClient(hub *Hub, userID uuid.UUID, conn *websocket.Conn) *Client {
	c := &Client{
		hub:       hub,
		userID:    userID,
		conn:      conn,
		send:      make(chan []byte, 256),
		rateLimit: newEventRateLimiter(10, time.Second),
	}
	if !hub.Register(c) {
		if conn != nil {
			_ = conn.WriteControl(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "maximum concurrent connections exceeded"),
				time.Now().Add(time.Second))
			conn.Close()
		}
		return nil
	}
	go c.writePump()
	go c.readPump()
	return c
}

func (c *Client) writePump() {
	ticker := time.NewTicker(30 * time.Second)
	defer func() {
		ticker.Stop()
		c.conn.Close()
		c.hub.Unregister(c)
	}()
	for {
		select {
		case msg, ok := <-c.send:
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
			if !ok {
				c.conn.WriteMessage(websocket.CloseMessage, []byte{}) //nolint:errcheck
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func (c *Client) readPump() {
	defer func() {
		c.hub.Unregister(c)
		c.conn.Close()
	}()
	c.conn.SetReadLimit(4096)
	c.conn.SetReadDeadline(time.Now().Add(60 * time.Second)) //nolint:errcheck
	c.conn.SetPongHandler(func(string) error {
		c.conn.SetReadDeadline(time.Now().Add(60 * time.Second)) //nolint:errcheck
		return nil
	})
	for {
		_, msg, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				log.Printf("ws: unexpected close for user %s: %v", c.userID, err)
			}
			return
		}
		// Client-to-server messages (e.g., typing indicators)
		var evt Event
		if err := json.Unmarshal(msg, &evt); err != nil {
			continue
		}

		if c.rateLimit != nil && !c.rateLimit.Allow() {
			// Per-connection rate limit exceeded; drop excessive event
			continue
		}

		switch evt.Type {
		case EventTypingStarted, EventTypingStopped:
			payloadMap, ok := evt.Payload.(map[string]any)
			if !ok {
				continue
			}
			convIDRaw, ok := payloadMap["conversation_id"]
			if !ok || convIDRaw == nil {
				continue
			}
			convIDStr, ok := convIDRaw.(string)
			if !ok {
				continue
			}
			convID, err := uuid.Parse(convIDStr)
			if err != nil {
				continue
			}

			// Ensure user_id matches authenticated client connection (prevent spoofing)
			payloadMap["user_id"] = c.userID.String()
			evt.Payload = payloadMap

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			participants, err := c.hub.GetParticipants(ctx, convID)
			cancel()
			if err == nil {
				isParticipant := false
				for _, p := range participants {
					if p == c.userID {
						isParticipant = true
						break
					}
				}
				if isParticipant {
					c.hub.SendToUsers(participants, evt)
				}
			}
		}
	}
}
