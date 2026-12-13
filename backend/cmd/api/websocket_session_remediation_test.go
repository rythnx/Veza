package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/rythnx/Veza/backend/internal/account"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/config"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/messaging"
	"github.com/rythnx/Veza/backend/internal/middleware"
)

func bindAuthToRealtime(authSvc *auth.Service, hub *messaging.Hub, ticketStore *messaging.TicketStore) {
	authSvc.SetRevocationHandler(func(ev auth.RevocationEvent) {
		switch ev.Type {
		case "session_id":
			if ev.SessionID != uuid.Nil {
				ticketStore.RevokeTicketsForSession(ev.SessionID)
				hub.DisconnectSession(ev.SessionID)
			}
		case "user_id":
			if ev.UserID != uuid.Nil {
				ticketStore.RevokeTicketsForUser(ev.UserID)
				hub.DisconnectUser(ev.UserID)
			}
		case "all":
			ticketStore.RevokeAllTickets()
			hub.DisconnectAll()
		case "reconnect":
			go hub.RevalidateOnce(authSvc.ValidateActiveSessions)
		}
	})
}

func issueWSTicketHTTP(t *testing.T, handler http.Handler, cookie *http.Cookie) string {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/v1/ws/ticket", nil)
	req.Header.Set("Origin", "http://localhost:5173")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating ws ticket, got %d (%s)", rec.Code, rec.Body.String())
	}
	var out struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Ticket == "" {
		t.Fatalf("decode ws ticket failed: err=%v body=%s", err, rec.Body.String())
	}
	return out.Ticket
}

func dialWSWithTicket(t *testing.T, srvURL, ticket string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(srvURL, "http") + "/api/v1/ws?ticket=" + url.QueryEscape(ticket)
	return websocket.DefaultDialer.Dial(wsURL, http.Header{"Origin": []string{"http://localhost:5173"}})
}

func expectWSClosedUnauthorized(t *testing.T, conn *websocket.Conn, label string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		_, _, err := conn.ReadMessage()
		if err != nil {
			var closeErr *websocket.CloseError
			if errors.As(err, &closeErr) {
				if closeErr.Code != messaging.CloseCodeUnauthorized {
					t.Fatalf("%s: expected WebSocket close code %d, got %d (%s)", label, messaging.CloseCodeUnauthorized, closeErr.Code, closeErr.Text)
				}
			}
			return
		}
	}
}

func TestVEZA002_SessionBoundWebSocketRevocationAndIsolation(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	cfg := &config.Config{
		Env:            "development",
		AllowedOrigins: []string{"http://localhost:5173"},
		TrustedProxies: []string{"127.0.0.1", "::1", "localhost"},
	}

	authSvc := auth.NewService(database, 10, 5)
	defer authSvc.Close()
	hub := messaging.NewHub()
	defer hub.Close()
	ticketStore := messaging.NewTicketStore(60 * time.Second)
	defer ticketStore.Close()
	bindAuthToRealtime(authSvc, hub, ticketStore)

	r := chi.NewRouter()
	r.Use(middleware.CORS(cfg.AllowedOrigins))
	r.Use(middleware.CSRF(cfg.AllowedOrigins))
	authn := middleware.NewAuthenticator(authSvc)
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	r.Route("/api/v1", func(r chi.Router) {
		r.Route("/auth", func(r chi.Router) {
			r.Post("/login", handleLogin(authSvc, cfg))
			r.Post("/reset-password", handleResetPassword(authSvc, hub))
			r.With(authn.Required).Post("/logout", handleLogout(authSvc, hub, cfg))
			r.With(authn.Required).Delete("/sessions/{sessionID}", handleRevokeSessionWithHub(authSvc, hub, ticketStore))
		})
		r.With(authn.Required).Post("/ws/ticket", handleCreateWSTicketWithAuth(ticketStore, authSvc))
		r.Get("/ws", handleWebSocket(ticketStore, authSvc, hub, upgrader))
	})

	srv := httptest.NewServer(r)
	defer srv.Close()

	suffix := time.Now().UnixNano()
	email := fmt.Sprintf("veza002-%d@example.com", suffix)
	username := fmt.Sprintf("veza002_%d", suffix%1000000)
	password := "SecurePass123!@#"
	userID := createVerifiedUser(t, database, email, username, password)
	defer hub.DisconnectUser(userID)

	loginSession := func() (*http.Cookie, uuid.UUID) {
		req := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://localhost:5173")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
		}
		var cookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "veza_session" {
				cookie = c
				break
			}
		}
		if cookie == nil {
			t.Fatal("missing veza_session cookie")
		}
		_, sid, _, err := authSvc.GetSessionDetails(context.Background(), cookie.Value)
		if err != nil || sid == uuid.Nil {
			t.Fatalf("GetSessionDetails failed: sid=%s err=%v", sid, err)
		}
		return cookie, sid
	}

	// Create 3 separate device sessions for the same user: s1, s2, s3
	c1, s1 := loginSession()
	c2, s2 := loginSession()
	c3, s3 := loginSession()

	// Connect WS on s1, s2, s3 AND mint an unconsumed pre-fetched ticket on s1
	t1 := issueWSTicketHTTP(t, r, c1)
	t1Unconsumed := issueWSTicketHTTP(t, r, c1)
	t2 := issueWSTicketHTTP(t, r, c2)
	t3 := issueWSTicketHTTP(t, r, c3)

	ws1, _, err := dialWSWithTicket(t, srv.URL, t1)
	if err != nil {
		t.Fatalf("dial ws1: %v", err)
	}
	defer ws1.Close()

	ws2, _, err := dialWSWithTicket(t, srv.URL, t2)
	if err != nil {
		t.Fatalf("dial ws2: %v", err)
	}
	defer ws2.Close()

	ws3, _, err := dialWSWithTicket(t, srv.URL, t3)
	if err != nil {
		t.Fatalf("dial ws3: %v", err)
	}
	defer ws3.Close()

	// Verify all 3 sessions registered selectively in Hub
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.UserConnectionCount(userID) == 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := hub.UserConnectionCount(userID); got != 3 {
		t.Fatalf("expected 3 concurrent user sessions in hub, got %d", got)
	}

	// 1. Revoke s1 specifically via DELETE /sessions/{s1} using s2's cookie:
	//    - ws1 MUST close immediately with 4401
	//    - pre-issued t1Unconsumed MUST be rejected (401)
	//    - ws2 and ws3 MUST remain connected!
	revReq := httptest.NewRequest("DELETE", "/api/v1/auth/sessions/"+s1.String(), nil)
	revReq.Header.Set("Origin", "http://localhost:5173")
	revReq.AddCookie(c2)
	revRec := httptest.NewRecorder()
	r.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke session s1 failed: %d %s", revRec.Code, revRec.Body.String())
	}

	expectWSClosedUnauthorized(t, ws1, "ws1 after s1 revoke")

	if _, resp, dialErr := dialWSWithTicket(t, srv.URL, t1Unconsumed); dialErr == nil || (resp != nil && resp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("expected 401 when using pre-minted ticket of revoked session s1, err=%v resp=%v", dialErr, resp)
	}

	if got := hub.SessionConnectionCount(s2); got != 1 {
		t.Fatalf("expected s2 to stay connected after revoking s1, count=%d", got)
	}
	if got := hub.SessionConnectionCount(s3); got != 1 {
		t.Fatalf("expected s3 to stay connected after revoking s1, count=%d", got)
	}

	// Broadcast must reach alive ws2 cleanly
	hub.SendToUser(userID, messaging.Event{Type: messaging.EventMessageCreated, Payload: map[string]any{"id": "alive-check"}})
	_ = ws2.SetReadDeadline(time.Now().Add(2 * time.Second))
	var recvEvt messaging.Event
	if err := ws2.ReadJSON(&recvEvt); err != nil || recvEvt.Type != messaging.EventMessageCreated {
		t.Fatalf("ws2 should still receive live events after s1 revocation, got err=%v evt=%+v", err, recvEvt)
	}

	// 2. Single-device logout on s2 MUST disconnect ONLY s2 and preserve s3!
	logoutReq := httptest.NewRequest("POST", "/api/v1/auth/logout", strings.NewReader(`{}`))
	logoutReq.Header.Set("Origin", "http://localhost:5173")
	logoutReq.AddCookie(c2)
	logoutRec := httptest.NewRecorder()
	r.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout s2 failed: %d %s", logoutRec.Code, logoutRec.Body.String())
	}

	expectWSClosedUnauthorized(t, ws2, "ws2 after single-session logout")
	if got := hub.SessionConnectionCount(s3); got != 1 {
		t.Fatalf("single-session logout of s2 must NOT kill s3 WS! count=%d", got)
	}

	// Consume recvEvt from ws3 and verify s3 still receives live events
	_ = ws3.SetReadDeadline(time.Now().Add(2 * time.Second))
	var evt3 messaging.Event
	if err := ws3.ReadJSON(&evt3); err != nil {
		t.Fatalf("ws3 expected queued broadcast event, got %v", err)
	}
	hub.SendToUser(userID, messaging.Event{Type: messaging.EventPresence, Payload: map[string]any{"online": true}})
	_ = ws3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := ws3.ReadJSON(&evt3); err != nil || evt3.Type != messaging.EventPresence {
		t.Fatalf("ws3 expected live event after s2 logout, got err=%v evt=%+v", err, evt3)
	}

	// 3. Direct session revocation / expiration enforcement via revalidation & timer:
	// Shorten s3 expiry in DB and verify periodic revalidation disconnects ws3!
	hub.StartSessionRevalidation(40*time.Millisecond, authSvc.ValidateActiveSessions)
	if _, err := database.Exec("UPDATE sessions SET revoked_at = now() WHERE id = $1", s3); err != nil {
		t.Fatalf("silent revoke s3 failed: %v", err)
	}
	expectWSClosedUnauthorized(t, ws3, "ws3 after silent DB revocation")
}

func TestVEZA002_CrossInstanceNotifyAndSessionExpiryTimer(t *testing.T) {
	baseURL := getRuntimePostgresURL()
	database := getRuntimeDB(t)
	defer database.Close()

	// Instance A & Instance B sharing PostgreSQL
	authA := auth.NewService(database, 10, 5)
	defer authA.Close()
	hubA := messaging.NewHub()
	defer hubA.Close()
	tsA := messaging.NewTicketStore(60 * time.Second)
	defer tsA.Close()
	bindAuthToRealtime(authA, hubA, tsA)

	authB := auth.NewService(database, 10, 5)
	defer authB.Close()
	if err := authB.StartSessionRevocationListener(baseURL); err != nil {
		t.Fatalf("StartSessionRevocationListener failed: %v", err)
	}
	hubB := messaging.NewHub()
	defer hubB.Close()
	tsB := messaging.NewTicketStore(60 * time.Second)
	defer tsB.Close()
	bindAuthToRealtime(authB, hubB, tsB)

	rB := chi.NewRouter()
	authnB := middleware.NewAuthenticator(authB)
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	rB.With(authnB.Required).Post("/api/v1/ws/ticket", handleCreateWSTicketWithAuth(tsB, authB))
	rB.Get("/api/v1/ws", handleWebSocket(tsB, authB, hubB, upgrader))

	srvB := httptest.NewServer(rB)
	defer srvB.Close()

	suffix := time.Now().UnixNano()
	userID := createVerifiedUser(t, database, fmt.Sprintf("veza002-x-%d@example.com", suffix), fmt.Sprintf("veza002x_%d", suffix%1000000), "SecurePass123!@#")
	sess, err := authA.CreateSession(context.Background(), userID)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// Give pq.Listener a brief moment to complete initial SUBSCRIBE on PostgreSQL
	time.Sleep(150 * time.Millisecond)

	// Connect client to Instance B using session from Instance A
	req := httptest.NewRequest("POST", "/api/v1/ws/ticket", nil)
	req.AddCookie(&http.Cookie{Name: "veza_session", Value: sess.Token})
	rec := httptest.NewRecorder()
	rB.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ticket on B failed: %d %s", rec.Code, rec.Body.String())
	}
	var ticketOut struct {
		Ticket string `json:"ticket"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ticketOut)

	wsB, _, err := dialWSWithTicket(t, srvB.URL, ticketOut.Ticket)
	if err != nil {
		t.Fatalf("dial Instance B WS failed: %v", err)
	}
	defer wsB.Close()

	// Revoke session on Instance A -> pg_notify propagates to Instance B -> disconnects wsB
	if err := authA.RevokeSessionByID(context.Background(), userID, sess.ID); err != nil {
		t.Fatalf("RevokeSessionByID on A failed: %v", err)
	}
	expectWSClosedUnauthorized(t, wsB, "ws on Instance B after cross-instance revoke on A")

	// Also verify timer-driven automatic disconnection at session expiration
	shortSess, err := authB.CreateSession(context.Background(), userID)
	if err != nil {
		t.Fatalf("create short session: %v", err)
	}
	if _, err := database.Exec("UPDATE sessions SET expires_at = $1 WHERE id = $2", time.Now().Add(250*time.Millisecond), shortSess.ID); err != nil {
		t.Fatalf("shorten session expiry: %v", err)
	}
	req2 := httptest.NewRequest("POST", "/api/v1/ws/ticket", nil)
	req2.AddCookie(&http.Cookie{Name: "veza_session", Value: shortSess.Token})
	rec2 := httptest.NewRecorder()
	rB.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("ticket for short session failed: %d %s", rec2.Code, rec2.Body.String())
	}
	var ticketOut2 struct {
		Ticket string `json:"ticket"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &ticketOut2)

	wsExp, _, err := dialWSWithTicket(t, srvB.URL, ticketOut2.Ticket)
	if err != nil {
		t.Fatalf("dial short session WS failed: %v", err)
	}
	defer wsExp.Close()

	expectWSClosedUnauthorized(t, wsExp, "ws after natural session expiration timer")
}

func TestADV002_CrossInstanceParticipantCacheAndReconnect(t *testing.T) {
	baseURL := getRuntimePostgresURL()
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	suffix := time.Now().UnixNano()
	alice := createVerifiedUser(t, database, fmt.Sprintf("adv002-a-%d@example.com", suffix), fmt.Sprintf("adv002a_%d", suffix%1000000), "SecurePass123!@#")
	bob := createVerifiedUser(t, database, fmt.Sprintf("adv002-b-%d@example.com", suffix), fmt.Sprintf("adv002b_%d", suffix%1000000), "SecurePass123!@#")

	// Instance A
	hubA := messaging.NewHub()
	defer hubA.Close()
	msgA := messaging.NewService(database, hubA)

	// Instance B listening on PostgreSQL
	authB := auth.NewService(database, 10, 5)
	defer authB.Close()
	hubB := messaging.NewHub()
	defer hubB.Close()
	tsB := messaging.NewTicketStore(60 * time.Second)
	defer tsB.Close()
	bindAuthToRealtime(authB, hubB, tsB)
	msgB := messaging.NewService(database, hubB)
	hubB.SetParticipantResolver(msgB.GetConversationParticipants)
	busB := db.NewNotifyBus(baseURL)
	defer busB.Close()
	authB.AttachNotificationBus(busB)
	hubB.AttachNotificationBus(busB)
	if err := busB.Start(); err != nil {
		t.Fatalf("NotifyBus Start B failed: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	group, err := msgA.CreateGroupConversation(ctx, alice, "ADV002 Cross-Instance Group", []uuid.UUID{bob})
	if err != nil {
		t.Fatalf("CreateGroupConversation: %v", err)
	}

	// Prime participant cache on Instance B -> [alice, bob]
	partsB1, err := hubB.GetParticipants(ctx, group.ID)
	if err != nil || len(partsB1) != 2 {
		t.Fatalf("expected 2 initial participants cached on B, got %v err=%v", partsB1, err)
	}

	// Remove bob on Instance A -> cross-instance pg_notify invalidates hubB participant cache
	if err := msgA.RemoveParticipantFromGroup(ctx, group.ID, alice, bob); err != nil {
		t.Fatalf("RemoveParticipantFromGroup on A: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	updated := false
	for time.Now().Before(deadline) {
		partsB2, gErr := hubB.GetParticipants(ctx, group.ID)
		if gErr == nil && len(partsB2) == 1 && partsB2[0] == alice {
			updated = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !updated {
		t.Fatal("Instance B participant cache remained stale after group removal on Instance A")
	}

	// Deleting a conversation on Instance A (even with hubA == nil) must invalidate cached participants on Instance B,
	// whereas a failed/unauthorized DeleteConversation must leave Instance B's cache untouched.
	groupDel, err := msgA.CreateGroupConversation(ctx, alice, "ADV002 DeleteConversation Group", []uuid.UUID{bob})
	if err != nil {
		t.Fatalf("CreateGroupConversation (delete): %v", err)
	}
	partsDel1, err := hubB.GetParticipants(ctx, groupDel.ID)
	if err != nil || len(partsDel1) != 2 {
		t.Fatalf("expected 2 initial participants cached on B before delete, got %v err=%v", partsDel1, err)
	}
	msgNoHub := messaging.NewService(database, nil)
	if err := msgNoHub.DeleteConversation(ctx, bob, groupDel.ID); !errors.Is(err, messaging.ErrCannotDelete) {
		t.Fatalf("expected ErrCannotDelete on unauthorized DeleteConversation, got: %v", err)
	}
	partsAfterDenied, err := hubB.GetParticipants(ctx, groupDel.ID)
	if err != nil || len(partsAfterDenied) != 2 {
		t.Fatalf("expected Instance B participant cache preserved after failed DeleteConversation, got %v err=%v", partsAfterDenied, err)
	}
	if err := msgNoHub.DeleteConversation(ctx, alice, groupDel.ID); err != nil {
		t.Fatalf("DeleteConversation on A failed: %v", err)
	}
	delDeadline := time.Now().Add(2 * time.Second)
	delInvalidated := false
	for time.Now().Before(delDeadline) {
		partsDel2, dErr := hubB.GetParticipants(ctx, groupDel.ID)
		if errors.Is(dErr, messaging.ErrConversationNotFound) || (dErr == nil && len(partsDel2) == 0) {
			delInvalidated = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !delInvalidated {
		t.Fatal("Instance B participant cache remained stale after DeleteConversation on Instance A")
	}

	// Failed listener startup MUST keep listenerHealthy=false and avoid stale cache serving
	authBad := auth.NewService(database, 10, 5)
	defer authBad.Close()
	if err := authBad.StartSessionRevocationListener("postgres://invalid:invalid@127.0.0.1:1/veza?sslmode=disable"); err == nil {
		t.Fatal("expected error from invalid revocation listener DSN")
	}
	if authBad.IsListenerHealthy() {
		t.Fatal("expected IsListenerHealthy=false when revocation listener failed to connect")
	}
	sessAlice, err := authBad.CreateSession(ctx, alice)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, _, _, err := authBad.GetSessionDetails(ctx, sessAlice.Token); err != nil {
		t.Fatalf("GetSessionDetails while healthy-bypass: %v", err)
	}
	if _, err := database.Exec("UPDATE sessions SET revoked_at = now() WHERE id = $1", sessAlice.ID); err != nil {
		t.Fatalf("direct revoke in DB: %v", err)
	}
	if _, _, _, err := authBad.GetSessionDetails(ctx, sessAlice.Token); err == nil {
		t.Fatal("expected GetSessionDetails to immediately observe DB revocation when listener is unhealthy")
	}

	// RevokeSessionByID error must NOT emit spurious revocation before DB update succeeds
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	authRevTest := auth.NewService(database, 10, 5)
	defer authRevTest.Close()
	spurious := false
	authRevTest.SetRevocationHandler(func(ev auth.RevocationEvent) {
		spurious = true
	})
	if err := authRevTest.RevokeSessionByID(canceledCtx, alice, uuid.New()); err == nil {
		t.Fatal("expected error on canceled RevokeSessionByID")
	}
	if spurious {
		t.Fatal("spurious revocation event emitted despite DB error")
	}
}

func TestADV002_UpgradeRevocationTOCTOUAndRevalidateFailClosed(t *testing.T) {
	t.Run("UpgradeVsRevocationBarrier", func(t *testing.T) {
		hub := messaging.NewHub()
		defer hub.Close()

		userID := uuid.New()
		sessionID := uuid.New()
		enteredVerify := make(chan struct{})
		releaseVerify := make(chan struct{})

		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		var serverClientMu sync.Mutex
		var serverClient *messaging.Client

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			c := messaging.NewSessionClientWithValidator(hub, userID, sessionID, time.Now().Add(time.Hour), conn, func(ctx context.Context, uid, sid uuid.UUID) (bool, error) {
				close(enteredVerify)
				<-releaseVerify
				return true, nil // Simulate stale DB read racing ahead of revocation
			})
			serverClientMu.Lock()
			serverClient = c
			serverClientMu.Unlock()
		}))
		defer srv.Close()

		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
		wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial test ws server: %v", err)
		}
		defer wsConn.Close()

		<-enteredVerify
		// Before activation, SendToUser must NOT deliver confidential messages, and DisconnectSession MUST win!
		hub.SendToUser(userID, messaging.Event{Type: messaging.EventMessageCreated, Payload: "confidential-pre-activation"})
		hub.DisconnectSession(sessionID)
		close(releaseVerify)

		_ = wsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, leakedPayload, readErr := wsConn.ReadMessage()
		if readErr == nil {
			t.Fatalf("expected immediate unauthorized close without delivering messages, got payload: %s", string(leakedPayload))
		}
		var closeErr *websocket.CloseError
		if !errors.As(readErr, &closeErr) || closeErr.Code != messaging.CloseCodeUnauthorized {
			t.Fatalf("expected close code %d, got err=%v", messaging.CloseCodeUnauthorized, readErr)
		}
		serverClientMu.Lock()
		gotClient := serverClient
		serverClientMu.Unlock()
		if gotClient != nil {
			t.Fatal("expected NewSessionClientWithValidator to return nil when revoked during upgrade")
		}
		if hub.SessionConnectionCount(sessionID) != 0 {
			t.Fatalf("expected 0 active connections for revoked session, got %d", hub.SessionConnectionCount(sessionID))
		}
	})

	t.Run("RevalidateOnceFailClosedAndIsolateHealthy", func(t *testing.T) {
		hub := messaging.NewHub()
		defer hub.Close()

		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		sessHealthy := uuid.New()
		sessBad := uuid.New()
		userHealthy := uuid.New()
		userBad := uuid.New()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			switch r.URL.Query().Get("which") {
			case "healthy":
				messaging.NewSessionClient(hub, userHealthy, sessHealthy, time.Now().Add(time.Hour), conn)
			case "bad":
				messaging.NewSessionClient(hub, userBad, sessBad, time.Now().Add(time.Hour), conn)
			}
		}))
		defer srv.Close()

		wsHealthy, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"?which=healthy", nil)
		if err != nil {
			t.Fatalf("dial healthy: %v", err)
		}
		defer wsHealthy.Close()
		wsBad, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"?which=bad", nil)
		if err != nil {
			t.Fatalf("dial bad: %v", err)
		}
		defer wsBad.Close()

		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if hub.SessionConnectionCount(sessHealthy) == 1 && hub.SessionConnectionCount(sessBad) == 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Batch validation errors out, per-session fallback confirms healthy survives while bad disconnects fail-closed!
		hub.RevalidateOnce(func(ctx context.Context, sids []uuid.UUID) (map[uuid.UUID]time.Time, error) {
			if len(sids) > 1 {
				return nil, errors.New("batch query failed")
			}
			if sids[0] == sessBad {
				return nil, errors.New("db validation timeout for sessBad")
			}
			return map[uuid.UUID]time.Time{sessHealthy: time.Now().Add(time.Hour)}, nil
		})

		expectWSClosedUnauthorized(t, wsBad, "unverifiable session disconnected fail-closed")
		if hub.SessionConnectionCount(sessBad) != 0 {
			t.Fatalf("expected sessBad disconnected, count=%d", hub.SessionConnectionCount(sessBad))
		}
		if hub.SessionConnectionCount(sessHealthy) != 1 {
			t.Fatalf("expected unrelated healthy session to remain active, count=%d", hub.SessionConnectionCount(sessHealthy))
		}

		// Single failing session must also disconnect fail-closed on DB error
		hub.RevalidateOnce(func(ctx context.Context, sids []uuid.UUID) (map[uuid.UUID]time.Time, error) {
			return nil, errors.New("total db outage")
		})
		expectWSClosedUnauthorized(t, wsHealthy, "single session during db outage disconnected fail-closed")
		if hub.SessionConnectionCount(sessHealthy) != 0 {
			t.Fatalf("expected sessHealthy disconnected on DB outage, count=%d", hub.SessionConnectionCount(sessHealthy))
		}
	})
}

func TestPriority1And4_NotifyBusIsolationFailClosedAndReconnect(t *testing.T) {
	baseURL := getRuntimePostgresURL()
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	suffix := time.Now().UnixNano()
	alice := createVerifiedUser(t, database, fmt.Sprintf("p14-a-%d@example.com", suffix), fmt.Sprintf("p14a_%d", suffix%1000000), "SecurePass123!@#")
	bob := createVerifiedUser(t, database, fmt.Sprintf("p14-b-%d@example.com", suffix), fmt.Sprintf("p14b_%d", suffix%1000000), "SecurePass123!@#")

	t.Run("FailedStartupDisablesParticipantCacheAndBypassesResolver", func(t *testing.T) {
		authBad := auth.NewService(database, 10, 5)
		defer authBad.Close()
		hubBad := messaging.NewHub()
		defer hubBad.Close()

		var mu sync.Mutex
		resolveCalls := 0
		convID := uuid.New()
		hubBad.SetParticipantResolver(func(ctx context.Context, id uuid.UUID) ([]uuid.UUID, error) {
			mu.Lock()
			resolveCalls++
			mu.Unlock()
			return []uuid.UUID{alice}, nil
		})

		badBus := db.NewNotifyBus("postgres://invalid:invalid@127.0.0.1:1/veza?sslmode=disable")
		defer badBus.Close()
		authBad.AttachNotificationBus(badBus)
		hubBad.AttachNotificationBus(badBus)

		if hubBad.IsParticipantCacheHealthy() || authBad.IsListenerHealthy() {
			t.Fatal("expected listener/cache health to start false after attaching unstarted NotifyBus")
		}
		if err := badBus.Start(); err == nil {
			t.Fatal("expected error starting NotifyBus with unreachable DSN")
		}
		if hubBad.IsParticipantCacheHealthy() || authBad.IsListenerHealthy() {
			t.Fatal("expected listener/cache health to remain false after failed startup")
		}

		for i := 0; i < 3; i++ {
			parts, err := hubBad.GetParticipants(ctx, convID)
			if err != nil || len(parts) != 1 || parts[0] != alice {
				t.Fatalf("unexpected GetParticipants result: %v err=%v", parts, err)
			}
		}
		mu.Lock()
		gotCalls := resolveCalls
		mu.Unlock()
		if gotCalls != 3 {
			t.Fatalf("expected failed-startup cache bypass to call resolver 3 times, got %d", gotCalls)
		}
	})

	t.Run("CanceledContextSurvivesPostCommitNotifyAndFailureLogsWithoutSecrets", func(t *testing.T) {
		msgA := messaging.NewService(database, nil)
		hubB := messaging.NewHub()
		defer hubB.Close()
		msgB := messaging.NewService(database, hubB)
		hubB.SetParticipantResolver(msgB.GetConversationParticipants)
		busB := db.NewNotifyBus(baseURL)
		defer busB.Close()
		hubB.AttachNotificationBus(busB)
		if err := busB.Start(); err != nil {
			t.Fatalf("busB Start: %v", err)
		}

		group, err := msgA.CreateGroupConversation(ctx, alice, "Canceled Notify Context Group", []uuid.UUID{bob})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}
		if parts, err := hubB.GetParticipants(ctx, group.ID); err != nil || len(parts) != 2 {
			t.Fatalf("expected 2 cached participants on hubB, got %v err=%v", parts, err)
		}

		// Update DB directly and trigger PublishParticipantInvalidation using an already-canceled caller ctx.
		if _, err := database.ExecContext(ctx, `DELETE FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, group.ID, bob); err != nil {
			t.Fatalf("direct delete participant: %v", err)
		}
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if err := messaging.PublishParticipantInvalidation(canceledCtx, database, group.ID); err != nil {
			t.Fatalf("expected PublishParticipantInvalidation to survive canceled caller context, got %v", err)
		}

		deadline := time.Now().Add(2 * time.Second)
		refreshed := false
		for time.Now().Before(deadline) {
			parts, gErr := hubB.GetParticipants(ctx, group.ID)
			if gErr == nil && len(parts) == 1 && parts[0] == alice {
				refreshed = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !refreshed {
			t.Fatal("hubB did not receive invalidation published with canceled caller context")
		}

		// Notification failure on closed DB must return error and log without secrets
		closedDB, err := db.Connect(baseURL)
		if err != nil {
			t.Fatalf("db.Connect: %v", err)
		}
		_ = closedDB.Close()

		var logBuf bytes.Buffer
		origOut := log.Writer()
		log.SetOutput(&logBuf)
		defer log.SetOutput(origOut)

		secretToken := "secret-session-token-value-should-never-log"
		if err := db.PublishNotification(ctx, closedDB, auth.SessionRevocationChannel, fmt.Sprintf(`{"token_hash":%q}`, secretToken)); err == nil {
			t.Fatal("expected db.PublishNotification error on closed database")
		}
		if err := messaging.PublishParticipantInvalidation(ctx, closedDB, group.ID); err == nil {
			t.Fatal("expected PublishParticipantInvalidation error on closed database")
		}
		logged := logBuf.String()
		if !strings.Contains(logged, messaging.ParticipantInvalidationChannel) || !strings.Contains(logged, auth.SessionRevocationChannel) {
			t.Fatalf("expected sanitized channel names in failure log, got: %q", logged)
		}
		if strings.Contains(logged, secretToken) {
			t.Fatalf("notification failure log leaked sensitive payload: %q", logged)
		}
	})

	t.Run("IndependentChannelDispatchWithoutAuthRevocationHandler", func(t *testing.T) {
		msgA := messaging.NewService(database, nil)
		authB := auth.NewService(database, 10, 5)
		defer authB.Close()
		authB.SetRevocationHandler(nil) // explicitly disable session-revocation callback!

		hubB := messaging.NewHub()
		defer hubB.Close()
		msgB := messaging.NewService(database, hubB)
		hubB.SetParticipantResolver(msgB.GetConversationParticipants)

		bus := db.NewNotifyBus(baseURL)
		defer bus.Close()
		authB.AttachNotificationBus(bus)
		hubB.AttachNotificationBus(bus)
		if err := bus.Start(); err != nil {
			t.Fatalf("bus Start: %v", err)
		}

		group, err := msgA.CreateGroupConversation(ctx, alice, "Decoupled Channel Group", []uuid.UUID{bob})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}
		if parts, err := hubB.GetParticipants(ctx, group.ID); err != nil || len(parts) != 2 {
			t.Fatalf("expected 2 initial participants, got %v err=%v", parts, err)
		}

		if err := msgA.RemoveParticipantFromGroup(ctx, group.ID, alice, bob); err != nil {
			t.Fatalf("RemoveParticipantFromGroup: %v", err)
		}

		deadline := time.Now().Add(2 * time.Second)
		updated := false
		for time.Now().Before(deadline) {
			parts, gErr := hubB.GetParticipants(ctx, group.ID)
			if gErr == nil && len(parts) == 1 && parts[0] == alice {
				updated = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !updated {
			t.Fatal("participant cache invalidation depended on auth revocation handler")
		}
	})

	t.Run("RealPGListenerDisconnectFlushesBypassAndReconnectRestores", func(t *testing.T) {
		u, err := url.Parse(baseURL)
		if err != nil {
			t.Fatalf("parse baseURL: %v", err)
		}
		appName := fmt.Sprintf("veza_disc_%d", suffix)
		q := u.Query()
		q.Set("application_name", appName)
		u.RawQuery = q.Encode()

		msgA := messaging.NewService(database, nil)
		authB := auth.NewService(database, 10, 5)
		defer authB.Close()
		hubB := messaging.NewHub()
		defer hubB.Close()
		msgB := messaging.NewService(database, hubB)

		var mu sync.Mutex
		resolveCount := 0
		healthTrace := make([]bool, 0, 8)
		disconnectSawUnhealthyHub := false
		hubB.SetParticipantResolver(func(ctx context.Context, convID uuid.UUID) ([]uuid.UUID, error) {
			mu.Lock()
			resolveCount++
			mu.Unlock()
			return msgB.GetConversationParticipants(ctx, convID)
		})

		bus := db.NewNotifyBus(u.String())
		defer bus.Close()
		authB.AttachNotificationBus(bus)
		hubB.AttachNotificationBus(bus)
		bus.OnHealthChange(func(healthy bool) {
			mu.Lock()
			healthTrace = append(healthTrace, healthy)
			if !healthy && !hubB.IsParticipantCacheHealthy() && !authB.IsListenerHealthy() {
				disconnectSawUnhealthyHub = true
			}
			mu.Unlock()
		})
		if err := bus.Start(); err != nil {
			t.Fatalf("bus.Start: %v", err)
		}

		group, err := msgA.CreateGroupConversation(ctx, alice, "Disconnect Reconnect Group", []uuid.UUID{bob})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}

		// Prime cache (1st call resolves DB, 2nd hits cache)
		if parts, err := hubB.GetParticipants(ctx, group.ID); err != nil || len(parts) != 2 {
			t.Fatalf("prime GetParticipants 1: %v err=%v", parts, err)
		}
		if parts, err := hubB.GetParticipants(ctx, group.ID); err != nil || len(parts) != 2 {
			t.Fatalf("prime GetParticipants 2: %v err=%v", parts, err)
		}
		mu.Lock()
		if resolveCount != 1 {
			mu.Unlock()
			t.Fatalf("expected 1 resolver call when cache healthy, got %d", resolveCount)
		}
		baselineLen := len(healthTrace)
		mu.Unlock()

		// Terminate ONLY the listener's PostgreSQL backend connection
		var backendPID int
		pidDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(pidDeadline) {
			err := database.QueryRowContext(ctx, `
				SELECT pid FROM pg_stat_activity
				WHERE application_name = $1 AND pid <> pg_backend_pid()
				LIMIT 1
			`, appName).Scan(&backendPID)
			if err == nil && backendPID > 0 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if backendPID == 0 {
			t.Fatal("failed to locate PG listener backend PID")
		}
		if _, err := database.ExecContext(ctx, `SELECT pg_terminate_backend($1)`, backendPID); err != nil {
			t.Fatalf("pg_terminate_backend: %v", err)
		}

		// Wait until health trace observes false (disconnect) followed by true (reconnect)
		reconnDeadline := time.Now().Add(5 * time.Second)
		reconnected := false
		for time.Now().Before(reconnDeadline) {
			mu.Lock()
			if len(healthTrace) >= baselineLen+2 {
				sawFalse, sawTrueAfterFalse := false, false
				for _, h := range healthTrace[baselineLen:] {
					if !h {
						sawFalse = true
					} else if sawFalse {
						sawTrueAfterFalse = true
					}
				}
				if sawFalse && sawTrueAfterFalse && hubB.IsParticipantCacheHealthy() && authB.IsListenerHealthy() {
					reconnected = true
				}
			}
			mu.Unlock()
			if reconnected {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		mu.Lock()
		sawDown := disconnectSawUnhealthyHub
		mu.Unlock()
		if !sawDown || !reconnected {
			t.Fatalf("expected fail-closed disconnect transition and reconnect recovery (sawDown=%v reconnected=%v trace=%v)", sawDown, reconnected, healthTrace)
		}

		// Cache must have been flushed on disconnect/reconnect before restoring normal caching:
		// 1st GetParticipants hits DB, 2nd hits restored cache!
		if _, err := hubB.GetParticipants(ctx, group.ID); err != nil {
			t.Fatalf("post-reconnect GetParticipants 1: %v", err)
		}
		if _, err := hubB.GetParticipants(ctx, group.ID); err != nil {
			t.Fatalf("post-reconnect GetParticipants 2: %v", err)
		}
		mu.Lock()
		postReconnCount := resolveCount
		mu.Unlock()
		if postReconnCount != 2 {
			t.Fatalf("expected 1 DB refresh after reconnect followed by restored cache hit (count=2), got %d", postReconnCount)
		}

		// Verify LISTEN still works after reconnect
		if err := msgA.RemoveParticipantFromGroup(ctx, group.ID, alice, bob); err != nil {
			t.Fatalf("post-reconnect RemoveParticipantFromGroup: %v", err)
		}
		invDeadline := time.Now().Add(2 * time.Second)
		invalidated := false
		for time.Now().Before(invDeadline) {
			parts, gErr := hubB.GetParticipants(ctx, group.ID)
			if gErr == nil && len(parts) == 1 && parts[0] == alice {
				invalidated = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !invalidated {
			t.Fatal("reconnected listener did not deliver participant invalidation")
		}

		// Closing the bus marks cache unhealthy and bypasses cache cleanly
		bus.Close()
		if hubB.IsParticipantCacheHealthy() || authB.IsListenerHealthy() {
			t.Fatal("expected cache/listener health false after bus.Close()")
		}
		_, _ = hubB.GetParticipants(ctx, group.ID)
		_, _ = hubB.GetParticipants(ctx, group.ID)
		mu.Lock()
		afterCloseCount := resolveCount
		mu.Unlock()
		if afterCloseCount < 5 {
			t.Fatalf("expected cache bypass after bus.Close() (>=5 total resolves), got %d", afterCloseCount)
		}
	})
}

func TestPriority2And3_DeleteConversationRaceAndLeaveGroupLastMember(t *testing.T) {
	baseURL := getRuntimePostgresURL()
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	suffix := time.Now().UnixNano()
	alice := createVerifiedUser(t, database, fmt.Sprintf("p23-a-%d@example.com", suffix), fmt.Sprintf("p23a_%d", suffix%1000000), "SecurePass123!@#")
	bob := createVerifiedUser(t, database, fmt.Sprintf("p23-b-%d@example.com", suffix), fmt.Sprintf("p23b_%d", suffix%1000000), "SecurePass123!@#")

	msgA := messaging.NewService(database, nil)
	hubB := messaging.NewHub()
	defer hubB.Close()
	msgB := messaging.NewService(database, hubB)
	hubB.SetParticipantResolver(msgB.GetConversationParticipants)
	busB := db.NewNotifyBus(baseURL)
	defer busB.Close()
	hubB.AttachNotificationBus(busB)
	if err := busB.Start(); err != nil {
		t.Fatalf("busB.Start: %v", err)
	}

	t.Run("LeaveGroupLastMemberInvalidatesSiblingReplica", func(t *testing.T) {
		group, err := msgA.CreateGroupConversation(ctx, alice, "Last Member Leave Group", []uuid.UUID{bob})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}
		if err := msgA.LeaveGroup(ctx, group.ID, bob); err != nil {
			t.Fatalf("bob LeaveGroup: %v", err)
		}
		parts1, err := hubB.GetParticipants(ctx, group.ID)
		if err != nil || len(parts1) != 1 || parts1[0] != alice {
			t.Fatalf("expected 1 cached participant on hubB, got %v err=%v", parts1, err)
		}

		if err := msgA.LeaveGroup(ctx, group.ID, alice); err != nil {
			t.Fatalf("LeaveGroup last member failed: %v", err)
		}

		deadline := time.Now().Add(2 * time.Second)
		invalidated := false
		for time.Now().Before(deadline) {
			_, gErr := hubB.GetParticipants(ctx, group.ID)
			if errors.Is(gErr, messaging.ErrConversationNotFound) {
				invalidated = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !invalidated {
			t.Fatal("hubB retained stale participant cache after last member LeaveGroup deleted group")
		}
	})

	t.Run("DeleteConversationDemotionAndRemovalRaces", func(t *testing.T) {
		group, err := msgA.CreateGroupConversation(ctx, alice, "Delete Race Group", []uuid.UUID{bob})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}
		if err := msgA.UpdateParticipantRole(ctx, group.ID, alice, bob, "admin"); err != nil {
			t.Fatalf("promote bob to admin: %v", err)
		}
		// Prime cache on replica B
		if parts, err := hubB.GetParticipants(ctx, group.ID); err != nil || len(parts) != 2 {
			t.Fatalf("prime hubB: %v err=%v", parts, err)
		}

		// Race 1: Hold FOR UPDATE on conversation while bob starts DeleteConversation, then demote bob -> member and commit.
		txLock, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		var lockedID uuid.UUID
		if err := txLock.QueryRowContext(ctx, `SELECT id FROM conversations WHERE id = $1 FOR UPDATE`, group.ID).Scan(&lockedID); err != nil {
			_ = txLock.Rollback()
			t.Fatalf("lock conversation: %v", err)
		}

		delErrCh := make(chan error, 1)
		go func() {
			delErrCh <- msgA.DeleteConversation(ctx, bob, group.ID)
		}()

		time.Sleep(100 * time.Millisecond)
		select {
		case earlyErr := <-delErrCh:
			_ = txLock.Rollback()
			t.Fatalf("DeleteConversation returned prematurely instead of blocking on conversations FOR UPDATE: %v", earlyErr)
		default:
		}

		if _, err := txLock.ExecContext(ctx, `UPDATE conversation_participants SET role = 'member' WHERE conversation_id = $1 AND user_id = $2`, group.ID, bob); err != nil {
			_ = txLock.Rollback()
			t.Fatalf("demote bob inside lock tx: %v", err)
		}
		if err := txLock.Commit(); err != nil {
			t.Fatalf("commit txLock: %v", err)
		}

		if err := <-delErrCh; !errors.Is(err, messaging.ErrCannotDelete) {
			t.Fatalf("expected ErrCannotDelete after concurrent demotion, got: %v", err)
		}

		var exists bool
		if err := database.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM conversations WHERE id = $1)`, group.ID).Scan(&exists); err != nil || !exists {
			t.Fatalf("conversation should remain intact after demoted DeleteConversation race, exists=%v err=%v", exists, err)
		}

		// Race 2: Re-promote bob to admin, lock conversation again, delete bob from participants while bob calls DeleteConversation.
		if err := msgA.UpdateParticipantRole(ctx, group.ID, alice, bob, "admin"); err != nil {
			t.Fatalf("re-promote bob: %v", err)
		}
		txLock2, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("BeginTx 2: %v", err)
		}
		if err := txLock2.QueryRowContext(ctx, `SELECT id FROM conversations WHERE id = $1 FOR UPDATE`, group.ID).Scan(&lockedID); err != nil {
			_ = txLock2.Rollback()
			t.Fatalf("lock conversation 2: %v", err)
		}

		delErrCh2 := make(chan error, 1)
		go func() {
			delErrCh2 <- msgA.DeleteConversation(ctx, bob, group.ID)
		}()

		time.Sleep(100 * time.Millisecond)
		select {
		case earlyErr := <-delErrCh2:
			_ = txLock2.Rollback()
			t.Fatalf("DeleteConversation 2 returned prematurely instead of blocking on FOR UPDATE: %v", earlyErr)
		default:
		}

		if _, err := txLock2.ExecContext(ctx, `DELETE FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, group.ID, bob); err != nil {
			_ = txLock2.Rollback()
			t.Fatalf("remove bob inside lock tx: %v", err)
		}
		if err := txLock2.Commit(); err != nil {
			t.Fatalf("commit txLock2: %v", err)
		}

		if err := <-delErrCh2; !errors.Is(err, messaging.ErrNotParticipant) {
			t.Fatalf("expected ErrNotParticipant after concurrent removal, got: %v", err)
		}

		// Authorized owner delete on group with nullable participant_a/b succeeds and invalidates hubB
		if err := msgA.DeleteConversation(ctx, alice, group.ID); err != nil {
			t.Fatalf("authorized group DeleteConversation failed: %v", err)
		}
		dm, err := msgA.GetOrCreateConversation(ctx, alice, bob)
		if err != nil {
			t.Fatalf("GetOrCreateConversation DM: %v", err)
		}
		if parts, err := hubB.GetParticipants(ctx, dm.ID); err != nil || len(parts) != 2 {
			t.Fatalf("prime DM cache on hubB: %v err=%v", parts, err)
		}
		if err := msgA.DeleteConversation(ctx, bob, dm.ID); err != nil {
			t.Fatalf("DM DeleteConversation failed: %v", err)
		}
		dmDeadline := time.Now().Add(2 * time.Second)
		dmInvalidated := false
		for time.Now().Before(dmDeadline) {
			_, dErr := hubB.GetParticipants(ctx, dm.ID)
			if errors.Is(dErr, messaging.ErrConversationNotFound) {
				dmInvalidated = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !dmInvalidated {
			t.Fatal("hubB kept stale DM participant cache after DeleteConversation")
		}
	})
}

func TestPriority1_TransactionalNotificationsAndSessionRevocations(t *testing.T) {
	baseURL := getRuntimePostgresURL()
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	suffix := time.Now().UnixNano()
	password := "StrongPass#2026!"
	aliceEmail := fmt.Sprintf("p1tx-a-%d@example.com", suffix)
	bobEmail := fmt.Sprintf("p1tx-b-%d@example.com", suffix)
	carolEmail := fmt.Sprintf("p1tx-c-%d@example.com", suffix)
	alice := createVerifiedUser(t, database, aliceEmail, fmt.Sprintf("p1txa_%d", suffix%1000000), password)
	bob := createVerifiedUser(t, database, bobEmail, fmt.Sprintf("p1txb_%d", suffix%1000000), password)
	carol := createVerifiedUser(t, database, carolEmail, fmt.Sprintf("p1txc_%d", suffix%1000000), password)

	// Shared observer NotifyBus verifying exact delivery count and channel separation.
	obsBus := db.NewNotifyBus(baseURL)
	defer obsBus.Close()

	var mu sync.Mutex
	var partPayloads []string
	var revPayloads []string
	obsBus.Subscribe(messaging.ParticipantInvalidationChannel, func(payload string) {
		mu.Lock()
		partPayloads = append(partPayloads, payload)
		mu.Unlock()
	})
	obsBus.Subscribe(auth.SessionRevocationChannel, func(payload string) {
		mu.Lock()
		revPayloads = append(revPayloads, payload)
		mu.Unlock()
	})
	if err := obsBus.Start(); err != nil {
		t.Fatalf("obsBus Start: %v", err)
	}

	resetObserved := func() {
		mu.Lock()
		partPayloads = nil
		revPayloads = nil
		mu.Unlock()
	}
	countFor := func(substr string) (int, int) {
		mu.Lock()
		defer mu.Unlock()
		pCount, rCount := 0, 0
		for _, p := range partPayloads {
			if strings.Contains(p, substr) {
				pCount++
			}
		}
		for _, r := range revPayloads {
			if strings.Contains(r, substr) {
				rCount++
			}
		}
		return pCount, rCount
	}

	t.Run("RollbackDropsNotificationAndCommitDeliversOnceWithoutDuplicates", func(t *testing.T) {
		msgA := messaging.NewService(database, nil)
		group, err := msgA.CreateGroupConversation(ctx, alice, "Transactional Notify Group", []uuid.UUID{bob})
		if err != nil {
			t.Fatalf("CreateGroupConversation: %v", err)
		}

		resetObserved()
		txRollback, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		if _, err := txRollback.ExecContext(ctx, `
			INSERT INTO conversation_participants (conversation_id, user_id, role)
			VALUES ($1, $2, 'member')
		`, group.ID, carol); err != nil {
			_ = txRollback.Rollback()
			t.Fatalf("tx insert member: %v", err)
		}
		if err := messaging.PublishParticipantInvalidationTx(ctx, txRollback, group.ID); err != nil {
			_ = txRollback.Rollback()
			t.Fatalf("PublishParticipantInvalidationTx: %v", err)
		}
		if err := txRollback.Rollback(); err != nil {
			t.Fatalf("Rollback: %v", err)
		}

		time.Sleep(250 * time.Millisecond)
		if pCnt, rCnt := countFor(group.ID.String()); pCnt != 0 || rCnt != 0 {
			t.Fatalf("expected 0 notifications after rollback, got participant=%d revocation=%d", pCnt, rCnt)
		}

		// Canceled context must abort group mutation before commit and emit 0 notifications.
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if err := msgA.RemoveParticipantFromGroup(canceledCtx, group.ID, alice, bob); err == nil {
			t.Fatal("expected canceled RemoveParticipantFromGroup to return error")
		}
		time.Sleep(200 * time.Millisecond)
		if pCnt, rCnt := countFor(group.ID.String()); pCnt != 0 || rCnt != 0 {
			t.Fatalf("expected 0 notifications on canceled mutation, got participant=%d revocation=%d", pCnt, rCnt)
		}

		// Helper asserting exact single delivery per committed mutation and 0 cross-channel leaks.
		assertSingleParticipantNotify := func(name string, op func() error) {
			t.Helper()
			resetObserved()
			if err := op(); err != nil {
				t.Fatalf("%s failed: %v", name, err)
			}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				pCnt, _ := countFor(group.ID.String())
				if pCnt >= 1 {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			// Brief settle window to catch any accidental duplicate post-commit publish.
			time.Sleep(150 * time.Millisecond)
			pCnt, rCnt := countFor(group.ID.String())
			if pCnt != 1 || rCnt != 0 {
				t.Fatalf("%s expected participant=1 revocation=0 notifications, got participant=%d revocation=%d", name, pCnt, rCnt)
			}
		}

		assertSingleParticipantNotify("AddParticipantsToGroup", func() error {
			_, err := msgA.AddParticipantsToGroup(ctx, group.ID, alice, []uuid.UUID{carol})
			return err
		})
		assertSingleParticipantNotify("UpdateParticipantRole", func() error {
			return msgA.UpdateParticipantRole(ctx, group.ID, alice, carol, "admin")
		})
		assertSingleParticipantNotify("RemoveParticipantFromGroup", func() error {
			return msgA.RemoveParticipantFromGroup(ctx, group.ID, alice, carol)
		})
		assertSingleParticipantNotify("DeleteConversation", func() error {
			return msgA.DeleteConversation(ctx, alice, group.ID)
		})
	})

	t.Run("TransactionalSessionRevocationsAcrossLogoutRevokeResetAndAccountDeletion", func(t *testing.T) {
		authA := auth.NewService(database, 10, 5)
		defer authA.Close()
		authB := auth.NewService(database, 10, 5)
		defer authB.Close()
		hubB := messaging.NewHub()
		defer hubB.Close()
		ticketsB := messaging.NewTicketStore(time.Minute)
		bindAuthToRealtime(authB, hubB, ticketsB)

		busB := db.NewNotifyBus(baseURL)
		defer busB.Close()
		authB.AttachNotificationBus(busB)
		hubB.AttachNotificationBus(busB)
		if err := busB.Start(); err != nil {
			t.Fatalf("busB Start: %v", err)
		}

		waitUntilInvalidOnB := func(label, token, expectedPayloadSubstr string) {
			t.Helper()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if _, _, _, err := authB.GetSessionDetails(ctx, token); err != nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if _, _, _, err := authB.GetSessionDetails(ctx, token); err == nil {
				t.Fatalf("%s: replica authB continued accepting cached revoked session", label)
			}
			time.Sleep(150 * time.Millisecond)
			pCnt, rCnt := countFor(expectedPayloadSubstr)
			if rCnt != 1 || pCnt != 0 {
				t.Fatalf("%s: expected single session revocation notify and 0 participant notifies, got rev=%d part=%d", label, rCnt, pCnt)
			}
		}

		// 1. LogoutSession transactional notify
		sLogout, err := authA.CreateSession(ctx, bob)
		if err != nil {
			t.Fatalf("CreateSession logout: %v", err)
		}
		if _, _, _, err := authB.GetSessionDetails(ctx, sLogout.Token); err != nil {
			t.Fatalf("prime B cache logout: %v", err)
		}
		resetObserved()
		if _, _, err := authA.LogoutSession(ctx, sLogout.Token); err != nil {
			t.Fatalf("LogoutSession: %v", err)
		}
		waitUntilInvalidOnB("LogoutSession", sLogout.Token, sLogout.ID.String())

		// 2. RevokeSessionByID transactional notify
		sByID, err := authA.CreateSession(ctx, bob)
		if err != nil {
			t.Fatalf("CreateSession revokeByID: %v", err)
		}
		if _, _, _, err := authB.GetSessionDetails(ctx, sByID.Token); err != nil {
			t.Fatalf("prime B cache revokeByID: %v", err)
		}
		resetObserved()
		if err := authA.RevokeSessionByID(ctx, bob, sByID.ID); err != nil {
			t.Fatalf("RevokeSessionByID: %v", err)
		}
		waitUntilInvalidOnB("RevokeSessionByID", sByID.Token, sByID.ID.String())

		// 3. RevokeAllUserSessions transactional notify
		sAll, err := authA.CreateSession(ctx, bob)
		if err != nil {
			t.Fatalf("CreateSession revokeAll: %v", err)
		}
		if _, _, _, err := authB.GetSessionDetails(ctx, sAll.Token); err != nil {
			t.Fatalf("prime B cache revokeAll: %v", err)
		}
		resetObserved()
		if err := authA.RevokeAllUserSessions(ctx, bob); err != nil {
			t.Fatalf("RevokeAllUserSessions: %v", err)
		}
		waitUntilInvalidOnB("RevokeAllUserSessions", sAll.Token, bob.String())

		// 4. ResetPassword transactional notify (single user_id notify on commit, no duplicate)
		sReset, err := authA.CreateSession(ctx, bob)
		if err != nil {
			t.Fatalf("CreateSession reset: %v", err)
		}
		if _, _, _, err := authB.GetSessionDetails(ctx, sReset.Token); err != nil {
			t.Fatalf("prime B cache reset: %v", err)
		}
		_, resetOTP, err := authA.ForgotPassword(ctx, bobEmail)
		if err != nil || resetOTP == "" {
			t.Fatalf("ForgotPassword: otp=%q err=%v", resetOTP, err)
		}
		resetObserved()
		newPass := "UpdatedPass#2026!"
		if _, err := authA.ResetPassword(ctx, bobEmail, resetOTP, newPass); err != nil {
			t.Fatalf("ResetPassword: %v", err)
		}
		waitUntilInvalidOnB("ResetPassword", sReset.Token, bob.String())

		// 5. Account RequestDeletion transactional notify (single user_id notify inside deletion tx)
		sDel, err := authA.CreateSession(ctx, alice)
		if err != nil {
			t.Fatalf("CreateSession account delete: %v", err)
		}
		if _, _, _, err := authB.GetSessionDetails(ctx, sDel.Token); err != nil {
			t.Fatalf("prime B cache account delete: %v", err)
		}
		accSvc := account.NewService(database, authA, messaging.NewHub())
		resetObserved()
		if _, err := accSvc.RequestDeletion(ctx, alice, password, "DELETE"); err != nil {
			t.Fatalf("RequestDeletion: %v", err)
		}
		waitUntilInvalidOnB("RequestDeletion", sDel.Token, alice.String())
		t.Cleanup(func() {
			_, _ = database.ExecContext(ctx, `DELETE FROM account_deletion_jobs WHERE user_id = $1`, alice)
		})

		// 6. Notification / DB failure must NOT emit local revocation OR claim logout succeeded.
		closedDB, err := db.Connect(baseURL)
		if err != nil {
			t.Fatalf("db.Connect: %v", err)
		}
		_ = closedDB.Close()
		authClosed := auth.NewService(closedDB, 10, 5)
		defer authClosed.Close()
		emitted := false
		authClosed.SetRevocationHandler(func(ev auth.RevocationEvent) {
			emitted = true
		})

		logoutHandler := handleLogout(authClosed, nil, &config.Config{})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
		req = req.WithContext(middleware.ContextWithUser(req.Context(), &auth.User{ID: carol}))
		rr := httptest.NewRecorder()
		logoutHandler.ServeHTTP(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 when logout revocation fails, got %d (%s)", rr.Code, rr.Body.String())
		}
		if err := authClosed.RevokeAllUserSessions(ctx, carol); err == nil {
			t.Fatal("expected error from RevokeAllUserSessions on closed DB")
		}
		if emitted {
			t.Fatal("revocation callback emitted despite closed-DB transaction failure")
		}
	})
}
