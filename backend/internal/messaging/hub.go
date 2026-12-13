// Package messaging — WebSocket hub for real-time event delivery.
package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/rythnx/Veza/backend/internal/db"
)

// ParticipantInvalidationChannel is the PostgreSQL LISTEN/NOTIFY channel used
// to invalidate cached conversation participant lists across API replicas.
const ParticipantInvalidationChannel = "messaging_participant_invalidations"

// EventType labels WebSocket events sent to the client.
type EventType string

const (
	EventMessageCreated       EventType = "message.created"
	EventMessageRead          EventType = "message.read"
	EventMessageUpdated       EventType = "message.updated"
	EventMessageEdited        EventType = "message.edited"
	EventMessageDeleted       EventType = "message.deleted"
	EventMessageExpired       EventType = "message.expired"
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

// CloseCodeUnauthorized is sent over WebSocket when a bound session expires or is revoked.
const CloseCodeUnauthorized = 4401

// Event is the envelope for all WebSocket messages.
type Event struct {
	Type    EventType `json:"type"`
	Payload any       `json:"payload"`
}

// Client represents a connected WebSocket user bound to a session.
type Client struct {
	userID           uuid.UUID
	sessionID        uuid.UUID
	sessionExpiresAt time.Time
	verified         atomic.Bool
	revoked          atomic.Bool
	pumpsStarted     atomic.Bool
	deferredStart    atomic.Bool
	conn             *websocket.Conn
	send             chan []byte
	hub              *Hub
	closeOnce        sync.Once
	closeMu          sync.Mutex
	closeCode        int
	closeReason      string
	cancelVerify     context.CancelFunc
	rateLimit        *EventRateLimiter
}

// SessionID returns the session ID bound to this WebSocket client (or uuid.Nil if unbound).
func (c *Client) SessionID() uuid.UUID {
	return c.sessionID
}

func (c *Client) setCloseReason(code int, reason string) {
	c.closeMu.Lock()
	c.closeCode = code
	c.closeReason = reason
	c.closeMu.Unlock()
}

func (c *Client) getCloseReason() (int, string) {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	return c.closeCode, c.closeReason
}

func (c *Client) closeSend() {
	c.closeOnce.Do(func() {
		close(c.send)
	})
}

func (c *Client) disconnectNow() {
	c.revoked.Store(true)
	c.closeMu.Lock()
	cancel := c.cancelVerify
	c.cancelVerify = nil
	c.closeMu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.closeSend()
	if !c.pumpsStarted.Load() && !c.deferredStart.Load() && c.conn != nil {
		code, reason := c.getCloseReason()
		if code == 0 {
			code = CloseCodeUnauthorized
			reason = "session revoked"
		}
		_ = c.conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(code, reason),
			time.Now().Add(time.Second))
		_ = c.conn.Close()
	}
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
	mu                      sync.RWMutex
	clients                 map[uuid.UUID]map[*Client]struct{} // userID → clients
	resolver                ParticipantResolverFunc
	participantMu           sync.RWMutex
	participantCache        map[uuid.UUID]participantCacheEntry
	participantEpoch        map[uuid.UUID]uint64
	globalParticipantEpoch  uint64
	participantCacheEnabled atomic.Bool
	busMu                   sync.Mutex
	ownedBus                *db.NotifyBus
	stopCh                  chan struct{}
	closeOnce               sync.Once
	revalWG                 sync.WaitGroup
}

// NewHub creates a WebSocket hub.
func NewHub() *Hub {
	h := &Hub{
		clients:          make(map[uuid.UUID]map[*Client]struct{}),
		participantCache: make(map[uuid.UUID]participantCacheEntry),
		participantEpoch: make(map[uuid.UUID]uint64),
		stopCh:           make(chan struct{}),
	}
	h.participantCacheEnabled.Store(true)
	return h
}

// Close stops background session revalidation goroutines cleanly.
func (h *Hub) Close() {
	if h == nil || h.stopCh == nil {
		return
	}
	h.busMu.Lock()
	b := h.ownedBus
	h.ownedBus = nil
	h.busMu.Unlock()
	if b != nil {
		b.Close()
	}
	h.handleParticipantCacheHealthChange(false)
	h.closeOnce.Do(func() {
		close(h.stopCh)
	})
	h.revalWG.Wait()
}

// IsParticipantCacheHealthy reports whether participant caching is currently active.
func (h *Hub) IsParticipantCacheHealthy() bool {
	if h == nil {
		return false
	}
	return h.participantCacheEnabled.Load()
}

// AttachNotificationBus subscribes Hub to participant-invalidation broadcasts and
// listener health transitions on a shared PostgreSQL LISTEN/NOTIFY bus.
func (h *Hub) AttachNotificationBus(bus *db.NotifyBus) {
	if h == nil || bus == nil {
		return
	}
	bus.Subscribe(ParticipantInvalidationChannel, h.handleParticipantInvalidationNotification)
	bus.OnHealthChange(h.handleParticipantCacheHealthChange)
}

// StartParticipantInvalidationListener opens a standalone PostgreSQL LISTEN connection
// on ParticipantInvalidationChannel.
func (h *Hub) StartParticipantInvalidationListener(connStr string) error {
	if h == nil {
		return errors.New("nil hub")
	}
	bus := db.NewNotifyBus(connStr)
	h.busMu.Lock()
	oldBus := h.ownedBus
	h.ownedBus = bus
	h.busMu.Unlock()
	if oldBus != nil {
		oldBus.Close()
	}
	h.AttachNotificationBus(bus)
	return bus.Start()
}

func (h *Hub) handleParticipantCacheHealthChange(healthy bool) {
	if h == nil {
		return
	}
	// Clear cache and toggle the gate under participantMu so in-flight DB resolvers
	// cannot populate stale entries after an outage begins or before flush completes.
	h.participantMu.Lock()
	h.globalParticipantEpoch++
	h.participantEpoch = make(map[uuid.UUID]uint64)
	if !healthy {
		h.participantCacheEnabled.Store(false)
		h.participantCache = make(map[uuid.UUID]participantCacheEntry)
	} else {
		h.participantCache = make(map[uuid.UUID]participantCacheEntry)
		h.participantCacheEnabled.Store(true)
	}
	h.participantMu.Unlock()
}

func (h *Hub) handleParticipantInvalidationNotification(extra string) {
	var msg struct {
		ConversationID string `json:"conversation_id"`
	}
	if err := json.Unmarshal([]byte(extra), &msg); err != nil {
		log.Printf("messaging: ignoring malformed participant invalidation notification")
		h.InvalidateAllParticipantCache()
		return
	}
	convID, err := uuid.Parse(msg.ConversationID)
	if err != nil || convID == uuid.Nil {
		log.Printf("messaging: ignoring participant invalidation notification with invalid conversation ID")
		h.InvalidateAllParticipantCache()
		return
	}
	h.InvalidateParticipantCache(convID)
}

// SetParticipantResolver registers a conversation participant resolver callback.
func (h *Hub) SetParticipantResolver(fn ParticipantResolverFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.resolver = fn
}

// activateClient atomically validates and enables message delivery for a newly registered client,
// failing closed if a session revocation raced with connection upgrade/registration.
func (h *Hub) activateClient(c *Client, ok bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	c.deferredStart.Store(false)
	if !ok || c.revoked.Load() {
		if set, found := h.clients[c.userID]; found {
			delete(set, c)
			if len(set) == 0 {
				delete(h.clients, c.userID)
			}
		}
		c.revoked.Store(true)
		return false
	}
	set, found := h.clients[c.userID]
	if !found {
		return false
	}
	if _, registered := set[c]; !registered {
		return false
	}
	c.pumpsStarted.Store(true)
	c.verified.Store(true)
	return true
}

// Register adds a client to the hub. Enforces maximum 5 concurrent connections per user.
func (h *Hub) Register(c *Client) bool {
	if c != nil && c.send != nil && !c.pumpsStarted.Load() && !c.deferredStart.Load() && c.conn == nil {
		// Legacy unit tests calling Register directly with a pre-built Client struct expect immediate delivery.
		c.verified.Store(true)
	}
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
	h.DisconnectUserWithReason(userID, CloseCodeUnauthorized, "session revoked")
}

// DisconnectUserWithReason terminates all active WebSocket connections for userID with a specific WebSocket close code/reason.
func (h *Hub) DisconnectUserWithReason(userID uuid.UUID, code int, reason string) {
	h.mu.Lock()
	clients, ok := h.clients[userID]
	if !ok {
		h.mu.Unlock()
		return
	}
	for c := range clients {
		c.revoked.Store(true)
		c.setCloseReason(code, reason)
	}
	delete(h.clients, userID)
	h.mu.Unlock()

	for c := range clients {
		c.disconnectNow()
	}
}

// DisconnectSession terminates only WebSocket connections bound to sessionID, leaving other sessions of the user active.
func (h *Hub) DisconnectSession(sessionID uuid.UUID) {
	h.DisconnectSessionWithReason(sessionID, CloseCodeUnauthorized, "session revoked")
}

// DisconnectSessionWithReason terminates WebSocket connections bound to sessionID using code/reason.
func (h *Hub) DisconnectSessionWithReason(sessionID uuid.UUID, code int, reason string) {
	if h == nil || sessionID == uuid.Nil {
		return
	}
	var matched []*Client

	h.mu.Lock()
	for uid, set := range h.clients {
		for c := range set {
			if c.sessionID == sessionID {
				c.revoked.Store(true)
				c.setCloseReason(code, reason)
				matched = append(matched, c)
				delete(set, c)
			}
		}
		if len(set) == 0 {
			delete(h.clients, uid)
		}
	}
	h.mu.Unlock()

	for _, c := range matched {
		c.disconnectNow()
	}
}

// DisconnectAll terminates every connected client on the hub.
func (h *Hub) DisconnectAll() {
	if h == nil {
		return
	}
	var all []*Client
	h.mu.Lock()
	for uid, set := range h.clients {
		for c := range set {
			c.revoked.Store(true)
			c.setCloseReason(CloseCodeUnauthorized, "session revoked")
			all = append(all, c)
		}
		delete(h.clients, uid)
	}
	h.mu.Unlock()

	for _, c := range all {
		c.disconnectNow()
	}
}

// SessionConnectionCount returns the number of active WebSocket clients bound to sessionID.
func (h *Hub) SessionConnectionCount(sessionID uuid.UUID) int {
	if h == nil || sessionID == uuid.Nil {
		return 0
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	count := 0
	for _, set := range h.clients {
		for c := range set {
			if c.sessionID == sessionID {
				count++
			}
		}
	}
	return count
}

// UserConnectionCount returns the total number of active WebSocket clients for userID.
func (h *Hub) UserConnectionCount(userID uuid.UUID) int {
	if h == nil || userID == uuid.Nil {
		return 0
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients[userID])
}

// StartSessionRevalidation periodically validates active session-bound connections against authoritative storage
// and disconnects any session that has been revoked, expired, or deactivated.
func (h *Hub) StartSessionRevalidation(interval time.Duration, checkFn func(ctx context.Context, sessionIDs []uuid.UUID) (map[uuid.UUID]time.Time, error)) {
	if h == nil || checkFn == nil || interval <= 0 {
		return
	}
	if h.stopCh == nil {
		return
	}
	h.revalWG.Add(1)
	go func() {
		defer h.revalWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				h.revalidateOnce(checkFn)
			case <-h.stopCh:
				return
			}
		}
	}()
}

// RevalidateOnce immediately checks all currently active session-bound clients against checkFn
// and enforces fail-closed disconnection for any revoked, expired, or unverifiable session.
func (h *Hub) RevalidateOnce(checkFn func(ctx context.Context, sessionIDs []uuid.UUID) (map[uuid.UUID]time.Time, error)) {
	h.revalidateOnce(checkFn)
}

func (h *Hub) revalidateOnce(checkFn func(ctx context.Context, sessionIDs []uuid.UUID) (map[uuid.UUID]time.Time, error)) {
	if h == nil || checkFn == nil {
		return
	}
	now := time.Now()
	seen := make(map[uuid.UUID]struct{})
	var toCheck []uuid.UUID
	var expiredLocal []uuid.UUID

	h.mu.RLock()
	for _, set := range h.clients {
		for c := range set {
			if c.sessionID == uuid.Nil {
				continue
			}
			if !c.sessionExpiresAt.IsZero() && !now.Before(c.sessionExpiresAt) {
				expiredLocal = append(expiredLocal, c.sessionID)
				continue
			}
			if _, ok := seen[c.sessionID]; !ok {
				seen[c.sessionID] = struct{}{}
				toCheck = append(toCheck, c.sessionID)
			}
		}
	}
	h.mu.RUnlock()

	for _, sid := range expiredLocal {
		h.DisconnectSessionWithReason(sid, CloseCodeUnauthorized, "session expired")
	}
	if len(toCheck) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	activeMap, err := checkFn(ctx, toCheck)
	cancel()
	if err != nil {
		// Fail closed: database/validation errors must never be treated as proof that sessions are valid.
		// If a batch check fails across multiple sessions, verify individually so unrelated healthy
		// verifiable sessions are not disconnected unnecessarily while unverifiable sessions fail closed.
		if len(toCheck) == 1 {
			h.DisconnectSessionWithReason(toCheck[0], CloseCodeUnauthorized, "session validation failed")
			return
		}
		for _, sid := range toCheck {
			subCtx, subCancel := context.WithTimeout(context.Background(), 2*time.Second)
			subMap, subErr := checkFn(subCtx, []uuid.UUID{sid})
			subCancel()
			if subErr != nil {
				h.DisconnectSessionWithReason(sid, CloseCodeUnauthorized, "session validation failed")
				continue
			}
			exp, ok := subMap[sid]
			if !ok {
				h.DisconnectSessionWithReason(sid, CloseCodeUnauthorized, "session revoked")
			} else if !exp.IsZero() && !time.Now().Before(exp) {
				h.DisconnectSessionWithReason(sid, CloseCodeUnauthorized, "session expired")
			}
		}
		return
	}

	for _, sid := range toCheck {
		exp, ok := activeMap[sid]
		if !ok {
			h.DisconnectSessionWithReason(sid, CloseCodeUnauthorized, "session revoked")
		} else if !exp.IsZero() && !time.Now().Before(exp) {
			h.DisconnectSessionWithReason(sid, CloseCodeUnauthorized, "session expired")
		}
	}
}

// GetParticipants retrieves conversation participants, utilizing an in-memory cache
// with 5-minute TTL to prevent database query exhaustion on typing events.
func (h *Hub) GetParticipants(ctx context.Context, convID uuid.UUID) ([]uuid.UUID, error) {
	h.participantMu.RLock()
	startGlobalEpoch := h.globalParticipantEpoch
	startConvEpoch := h.participantEpoch[convID]
	if h.participantCacheEnabled.Load() {
		entry, ok := h.participantCache[convID]
		if ok && time.Now().Before(entry.expiresAt) {
			h.participantMu.RUnlock()
			return entry.participants, nil
		}
	}
	h.participantMu.RUnlock()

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

	if h.participantCacheEnabled.Load() {
		h.participantMu.Lock()
		// Re-check health and epochs under participantMu so an in-flight DB lookup cannot populate
		// stale entries across concurrent invalidations or disconnects.
		if h.participantCacheEnabled.Load() &&
			h.globalParticipantEpoch == startGlobalEpoch &&
			h.participantEpoch[convID] == startConvEpoch {
			h.participantCache[convID] = participantCacheEntry{
				participants: participants,
				expiresAt:    time.Now().Add(5 * time.Minute),
			}
		}
		h.participantMu.Unlock()
	}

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
	h.participantEpoch[convID]++
	delete(h.participantCache, convID)
	h.participantMu.Unlock()
}

// InvalidateAllParticipantCache clears every cached conversation participant list
// (e.g., on database LISTEN/NOTIFY listener reconnect when invalidations may have been missed).
func (h *Hub) InvalidateAllParticipantCache() {
	if h == nil {
		return
	}
	h.participantMu.Lock()
	h.globalParticipantEpoch++
	h.participantEpoch = make(map[uuid.UUID]uint64)
	h.participantCache = make(map[uuid.UUID]participantCacheEntry)
	h.participantMu.Unlock()
}

func disconnectSlowConsumer(c *Client) {
	if c.revoked.CompareAndSwap(false, true) {
		c.setCloseReason(websocket.CloseGoingAway, "slow consumer")
		go c.disconnectNow()
	}
}

// SendToUser delivers an event to all verified connections for a specific user.
func (h *Hub) SendToUser(userID uuid.UUID, evt Event) {
	data, err := json.Marshal(evt)
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients[userID] {
		if !c.verified.Load() || c.revoked.Load() {
			continue
		}
		select {
		case c.send <- data:
		default:
			// Buffer full (slow consumer) — teardown connection cleanly once
			disconnectSlowConsumer(c)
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
			if !c.verified.Load() || c.revoked.Load() {
				continue
			}
			select {
			case c.send <- data:
			default:
				// Buffer full (slow consumer) — teardown connection cleanly once
				disconnectSlowConsumer(c)
			}
		}
	}
}

// NewClient creates a WebSocket client and starts its read/write pumps.
func NewClient(hub *Hub, userID uuid.UUID, conn *websocket.Conn) *Client {
	return NewSessionClient(hub, userID, uuid.Nil, time.Time{}, conn)
}

// NewSessionClient creates a session-bound WebSocket client and starts its read/write pumps.
func NewSessionClient(hub *Hub, userID, sessionID uuid.UUID, sessionExpiresAt time.Time, conn *websocket.Conn) *Client {
	return NewSessionClientWithValidator(hub, userID, sessionID, sessionExpiresAt, conn, nil)
}

// SessionValidatorFunc validates that a user session remains active after hub registration.
type SessionValidatorFunc func(ctx context.Context, userID, sessionID uuid.UUID) (bool, error)

// NewSessionClientWithValidator registers a session-bound client in the hub, runs validator (if provided)
// after registration to eliminate upgrade-vs-revocation TOCTOU races, and starts pumps only once activated.
func NewSessionClientWithValidator(hub *Hub, userID, sessionID uuid.UUID, sessionExpiresAt time.Time, conn *websocket.Conn, verifyFn SessionValidatorFunc) *Client {
	if !sessionExpiresAt.IsZero() && !time.Now().Before(sessionExpiresAt) {
		if conn != nil {
			_ = conn.WriteControl(websocket.CloseMessage,
				websocket.FormatCloseMessage(CloseCodeUnauthorized, "session expired"),
				time.Now().Add(time.Second))
			conn.Close()
		}
		return nil
	}
	verifyCtx, cancelVerify := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelVerify()
	c := &Client{
		hub:              hub,
		userID:           userID,
		sessionID:        sessionID,
		sessionExpiresAt: sessionExpiresAt,
		conn:             conn,
		send:             make(chan []byte, 256),
		rateLimit:        newEventRateLimiter(10, time.Second),
	}
	c.deferredStart.Store(true)
	c.closeMu.Lock()
	c.cancelVerify = cancelVerify
	c.closeMu.Unlock()
	if !hub.Register(c) {
		if conn != nil {
			_ = conn.WriteControl(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "maximum concurrent connections exceeded"),
				time.Now().Add(time.Second))
			conn.Close()
		}
		return nil
	}

	valid := true
	if verifyFn != nil {
		active, err := verifyFn(verifyCtx, userID, sessionID)
		valid = err == nil && active
	}
	c.closeMu.Lock()
	c.cancelVerify = nil
	c.closeMu.Unlock()
	if !hub.activateClient(c, valid) {
		c.closeSend()
		if conn != nil {
			code, reason := c.getCloseReason()
			if code == 0 {
				code = CloseCodeUnauthorized
				reason = "session revoked"
			}
			_ = conn.WriteControl(websocket.CloseMessage,
				websocket.FormatCloseMessage(code, reason),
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
	var expTimer *time.Timer
	var expCh <-chan time.Time
	if !c.sessionExpiresAt.IsZero() {
		wait := time.Until(c.sessionExpiresAt)
		if wait < 0 {
			wait = 0
		}
		expTimer = time.NewTimer(wait)
		expCh = expTimer.C
	}
	defer func() {
		ticker.Stop()
		if expTimer != nil {
			expTimer.Stop()
		}
		c.conn.Close()
		c.hub.Unregister(c)
	}()
	for {
		select {
		case msg, ok := <-c.send:
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
			if !ok {
				code, reason := c.getCloseReason()
				if code != 0 {
					_ = c.conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason))
				} else {
					_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				}
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-expCh:
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
			_ = c.conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(CloseCodeUnauthorized, "session expired"))
			return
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
		if c.rateLimit != nil && !c.rateLimit.Allow() {
			// Per-connection rate limit exceeded; drop excessive event before parsing
			continue
		}

		// Client-to-server messages (e.g., typing indicators)
		var evt Event
		if err := json.Unmarshal(msg, &evt); err != nil {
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

			// Emit a strictly sanitized typing payload so arbitrary client keys cannot be rebroadcast
			cleanEvt := Event{
				Type: evt.Type,
				Payload: map[string]any{
					"conversation_id": convID.String(),
					"user_id":         c.userID.String(),
				},
			}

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
					c.hub.SendToUsers(participants, cleanEvt)
				}
			}
		}
	}
}
