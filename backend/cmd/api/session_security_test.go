package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/config"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/messaging"
	"github.com/rythnx/Veza/backend/internal/middleware"
)

func setupTestServer(t *testing.T, database *db.DB, cfg *config.Config) (http.Handler, *auth.Service, *messaging.TicketStore) {
	t.Helper()
	authSvc := auth.NewService(database, 10, 5)
	ticketStore := messaging.NewTicketStore(60 * time.Second)
	t.Cleanup(func() {
		ticketStore.Close()
	})

	r := chi.NewRouter()
	r.Use(middleware.CORS(cfg.AllowedOrigins))
	r.Use(middleware.CSRF(cfg.AllowedOrigins))
	r.Use(middleware.SecurityHeaders)

	authn := middleware.NewAuthenticator(authSvc)

	wsUpgrader := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			origin := r.Header.Get("Origin")
			if cfg.IsDev() {
				return true
			}
			if origin == "" {
				return false
			}
			for _, o := range cfg.AllowedOrigins {
				if origin == o {
					return true
				}
			}
			if u, err := url.Parse(origin); err == nil {
				if strings.EqualFold(u.Host, r.Host) {
					return true
				}
			}
			return false
		},
	}

	r.Route("/api/v1", func(r chi.Router) {
		r.Route("/auth", func(r chi.Router) {
			r.Post("/login", handleLogin(authSvc, cfg))
			r.With(authn.Required).Post("/logout", handleLogout(authSvc, nil, cfg))
			r.With(authn.Required).Get("/me", handleMe(database, cfg))
		})
		r.With(authn.Required).Post("/ws/ticket", handleCreateWSTicket(ticketStore))
		r.Get("/ws", handleWebSocket(ticketStore, authSvc, nil, wsUpgrader))
	})

	return r, authSvc, ticketStore
}

func createVerifiedUser(t *testing.T, database *db.DB, email, username, password string) uuid.UUID {
	t.Helper()
	authSvc := auth.NewService(database, 10, 5)
	u, _, err := authSvc.Register(context.Background(), auth.RegisterInput{
		Username:    username,
		DisplayName: username,
		Email:       email,
		Password:    password,
	})
	if err != nil {
		t.Fatalf("failed to register user %s: %v", username, err)
	}
	_, err = database.Exec("UPDATE users SET is_verified = true WHERE id = $1", u.ID)
	if err != nil {
		t.Fatalf("failed to mark user verified: %v", err)
	}
	return u.ID
}

func TestSessionCookieLifecycleAndCSRF(t *testing.T) {
	database := getRuntimeDB(t)
	if err := ensureMigrations(database); err != nil {
		t.Fatalf("migrations failed: %v", err)
	}

	cfg := &config.Config{
		Env:            "development",
		AllowedOrigins: []string{"http://localhost:5173"},
		TrustedProxies: []string{"127.0.0.1", "::1", "localhost"},
	}

	handler, _, _ := setupTestServer(t, database, cfg)

	email := fmt.Sprintf("cookie-test-%d@example.com", time.Now().UnixNano())
	password := "SecurePass123!@#"
	username := fmt.Sprintf("cookietest%d", time.Now().UnixNano()%100000)
	createVerifiedUser(t, database, email, username, password)

	// 1. POST /api/v1/auth/login sets HttpOnly cookie
	loginBody := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	loginReq := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Origin", "http://localhost:5173")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)

	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: code %d, body: %s", loginRec.Code, loginRec.Body.String())
	}

	var sessionCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "veza_session" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected veza_session cookie in login response, none found")
	}
	if !sessionCookie.HttpOnly {
		t.Errorf("expected HttpOnly: true on veza_session cookie, got false")
	}
	if sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("expected SameSite: Lax on veza_session cookie, got %v", sessionCookie.SameSite)
	}
	if sessionCookie.Path != "/" {
		t.Errorf("expected Path: / on veza_session cookie, got %q", sessionCookie.Path)
	}
	if sessionCookie.MaxAge <= 0 {
		t.Errorf("expected positive MaxAge on veza_session cookie, got %d", sessionCookie.MaxAge)
	}

	// 2. GET /api/v1/auth/me authenticates with veza_session cookie
	meReq := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	meReq.AddCookie(sessionCookie)
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)

	if meRec.Code != http.StatusOK {
		t.Fatalf("auth/me with cookie failed: code %d, body: %s", meRec.Code, meRec.Body.String())
	}
	var meRes map[string]any
	if err := json.Unmarshal(meRec.Body.Bytes(), &meRes); err != nil || meRes["email"] != email {
		t.Fatalf("expected profile for %s, got %v", email, meRes)
	}

	// 3. CSRF Protection: Cross-origin state-changing request from untrusted origin is rejected with 403
	csrfReq := httptest.NewRequest("POST", "/api/v1/auth/logout", strings.NewReader(`{}`))
	csrfReq.Header.Set("Origin", "https://malicious-site.attacker.com")
	csrfReq.AddCookie(sessionCookie)
	csrfRec := httptest.NewRecorder()
	handler.ServeHTTP(csrfRec, csrfReq)

	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for untrusted CSRF Origin, got %d", csrfRec.Code)
	}
	if !strings.Contains(csrfRec.Body.String(), "csrf_origin_mismatch") {
		t.Errorf("expected csrf_origin_mismatch in body, got %s", csrfRec.Body.String())
	}

	// 4. POST /api/v1/auth/logout with approved origin succeeds and expires cookie
	logoutReq := httptest.NewRequest("POST", "/api/v1/auth/logout", strings.NewReader(`{}`))
	logoutReq.Header.Set("Origin", "http://localhost:5173")
	logoutReq.AddCookie(sessionCookie)
	logoutRec := httptest.NewRecorder()
	handler.ServeHTTP(logoutRec, logoutReq)

	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout failed: code %d, body: %s", logoutRec.Code, logoutRec.Body.String())
	}

	var expiredCookie *http.Cookie
	for _, c := range logoutRec.Result().Cookies() {
		if c.Name == "veza_session" {
			expiredCookie = c
			break
		}
	}
	if expiredCookie == nil || expiredCookie.MaxAge >= 0 || expiredCookie.Value != "" {
		t.Fatalf("expected expired veza_session cookie (MaxAge < 0), got: %+v", expiredCookie)
	}

	// 5. Subsequent request with the logged-out session fails (401 Unauthorized)
	postLogoutReq := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	postLogoutReq.AddCookie(sessionCookie) // using old session token
	postLogoutRec := httptest.NewRecorder()
	handler.ServeHTTP(postLogoutRec, postLogoutReq)

	if postLogoutRec.Code != http.StatusUnauthorized {
		t.Fatalf("logged-out session should return 401 Unauthorized, got %d", postLogoutRec.Code)
	}
}

func TestLegacyTokenMigration(t *testing.T) {
	database := getRuntimeDB(t)
	if err := ensureMigrations(database); err != nil {
		t.Fatalf("migrations failed: %v", err)
	}

	cfg := &config.Config{
		Env:            "development",
		AllowedOrigins: []string{"http://localhost:5173"},
		TrustedProxies: []string{"127.0.0.1", "::1", "localhost"},
	}

	handler, authSvc, _ := setupTestServer(t, database, cfg)

	email := fmt.Sprintf("legacy-mig-%d@example.com", time.Now().UnixNano())
	password := "LegacyPass123!@#"
	username := fmt.Sprintf("legacymig%d", time.Now().UnixNano()%100000)
	userID := createVerifiedUser(t, database, email, username, password)

	// Simulate a legacy session created earlier
	_, sess, err := authSvc.Login(context.Background(), email, password)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}
	legacyToken := sess.Token

	// Client opens app and sends legacy token in Authorization: Bearer <token> to /auth/me
	req := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+legacyToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("legacy migration request failed: code %d, body: %s", rec.Code, rec.Body.String())
	}

	// Verify server issued Set-Cookie: veza_session=<legacyToken> to seamlessly upgrade
	var migratedCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "veza_session" {
			migratedCookie = c
			break
		}
	}
	if migratedCookie == nil {
		t.Fatal("expected veza_session cookie set during legacy token migration, none found")
	}
	if migratedCookie.Value != legacyToken {
		t.Fatalf("expected cookie value %q to match migrated token, got %q", legacyToken, migratedCookie.Value)
	}
	if !migratedCookie.HttpOnly {
		t.Errorf("migrated cookie must be HttpOnly")
	}

	_ = userID
}

func TestWebSocketAuthenticationAndReplay(t *testing.T) {
	database := getRuntimeDB(t)
	if err := ensureMigrations(database); err != nil {
		t.Fatalf("migrations failed: %v", err)
	}

	cfg := &config.Config{
		Env:            "development",
		AllowedOrigins: []string{"http://localhost:5173"},
		TrustedProxies: []string{"127.0.0.1", "::1", "localhost"},
	}

	handler, authSvc, ticketStore := setupTestServer(t, database, cfg)

	email := fmt.Sprintf("ws-test-%d@example.com", time.Now().UnixNano())
	password := "WSPassword123!@#"
	username := fmt.Sprintf("wstest%d", time.Now().UnixNano()%100000)
	createVerifiedUser(t, database, email, username, password)

	_, sess, err := authSvc.Login(context.Background(), email, password)
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	// 1. POST /api/v1/ws/ticket using session cookie
	ticketReq := httptest.NewRequest("POST", "/api/v1/ws/ticket", strings.NewReader(`{}`))
	ticketReq.Header.Set("Origin", "http://localhost:5173")
	ticketReq.AddCookie(&http.Cookie{Name: "veza_session", Value: sess.Token})
	ticketRec := httptest.NewRecorder()
	handler.ServeHTTP(ticketRec, ticketReq)

	if ticketRec.Code != http.StatusOK {
		t.Fatalf("ws/ticket request failed: code %d, body: %s", ticketRec.Code, ticketRec.Body.String())
	}

	var ticketRes struct {
		Ticket    string `json:"ticket"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.Unmarshal(ticketRec.Body.Bytes(), &ticketRes); err != nil || ticketRes.Ticket == "" {
		t.Fatalf("invalid ticket response: %s", ticketRec.Body.String())
	}

	// 2. First consumption: Ticket is valid and returns the bound user ID
	userID, err := ticketStore.ConsumeTicket(ticketRes.Ticket)
	if err != nil {
		t.Fatalf("first ticket consumption failed: %v", err)
	}
	if userID == uuid.Nil {
		t.Fatal("expected non-nil userID from ticket")
	}

	// 3. Replay attack: Consuming the exact same ticket a second time MUST FAIL (replay prevention)
	replayedID, err := ticketStore.ConsumeTicket(ticketRes.Ticket)
	if err == nil {
		t.Fatalf("ticket replay attack should have failed, but succeeded with userID %s", replayedID)
	}
	if err != messaging.ErrTicketReplayed {
		t.Errorf("expected ErrTicketReplayed, got %v", err)
	}
}

func TestWebSocketOriginRestrictionsInProduction(t *testing.T) {
	database := getRuntimeDB(t)
	if err := ensureMigrations(database); err != nil {
		t.Fatalf("migrations failed: %v", err)
	}

	// Production configuration with strict allowed origins
	cfg := &config.Config{
		Env:            "production",
		AllowedOrigins: []string{"https://veza.example.com"},
		TrustedProxies: []string{"127.0.0.1", "::1", "localhost"},
	}

	handler, authSvc, ticketStore := setupTestServer(t, database, cfg)

	email := fmt.Sprintf("ws-prod-%d@example.com", time.Now().UnixNano())
	userWS := fmt.Sprintf("wsprod%d", time.Now().UnixNano()%100000)
	userID := createVerifiedUser(t, database, email, userWS, "WsPassword123!")

	sess, err := authSvc.CreateSession(context.Background(), userID)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}
	validTicket, err := ticketStore.CreateSessionTicket(userID, sess.ID, sess.ExpiresAt)
	if err != nil {
		t.Fatalf("failed to create valid ticket: %v", err)
	}

	// WebSocket handshake attempt from untrusted origin (Cross-Site WebSocket Hijacking attack)
	wsReq := httptest.NewRequest("GET", "/api/v1/ws?ticket="+validTicket, nil)
	wsReq.Header.Set("Origin", "https://evil-site.attack.com")
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Sec-WebSocket-Version", "13")
	wsReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")

	wsRec := httptest.NewRecorder()
	handler.ServeHTTP(wsRec, wsReq)

	// Gorilla websocket upgrader rejects origin with 403 Forbidden
	if wsRec.Code != http.StatusForbidden {
		t.Fatalf("production WebSocket handshake from untrusted origin must be rejected with 403, got %d", wsRec.Code)
	}
}

func TestTwoAuthenticatedAccountsSessionIsolation(t *testing.T) {
	database := getRuntimeDB(t)
	if err := ensureMigrations(database); err != nil {
		t.Fatalf("migrations failed: %v", err)
	}

	cfg := &config.Config{
		Env:            "development",
		AllowedOrigins: []string{"http://localhost:5173"},
		TrustedProxies: []string{"127.0.0.1", "::1", "localhost"},
	}

	handler, authSvc, _ := setupTestServer(t, database, cfg)

	// Create Account A (Alice)
	emailA := fmt.Sprintf("alice-%d@example.com", time.Now().UnixNano())
	userA := fmt.Sprintf("alice%d", time.Now().UnixNano()%100000)
	createVerifiedUser(t, database, emailA, userA, "AlicePass123!")
	_, sessA, err := authSvc.Login(context.Background(), emailA, "AlicePass123!")
	if err != nil {
		t.Fatalf("alice login failed: %v", err)
	}

	// Create Account B (Bob)
	emailB := fmt.Sprintf("bob-%d@example.com", time.Now().UnixNano()+1)
	userB := fmt.Sprintf("bob%d", (time.Now().UnixNano()+1)%100000)
	createVerifiedUser(t, database, emailB, userB, "BobPass123!")
	_, sessB, err := authSvc.Login(context.Background(), emailB, "BobPass123!")
	if err != nil {
		t.Fatalf("bob login failed: %v", err)
	}

	// Alice queries /auth/me with Cookie A
	reqA := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	reqA.AddCookie(&http.Cookie{Name: "veza_session", Value: sessA.Token})
	recA := httptest.NewRecorder()
	handler.ServeHTTP(recA, reqA)

	if recA.Code != http.StatusOK {
		t.Fatalf("alice /auth/me failed: %d", recA.Code)
	}
	var resA map[string]any
	json.Unmarshal(recA.Body.Bytes(), &resA)
	if resA["email"] != emailA {
		t.Fatalf("expected Alice's email %s, got %v", emailA, resA["email"])
	}

	// Bob queries /auth/me with Cookie B
	reqB := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	reqB.AddCookie(&http.Cookie{Name: "veza_session", Value: sessB.Token})
	recB := httptest.NewRecorder()
	handler.ServeHTTP(recB, reqB)

	if recB.Code != http.StatusOK {
		t.Fatalf("bob /auth/me failed: %d", recB.Code)
	}
	var resB map[string]any
	json.Unmarshal(recB.Body.Bytes(), &resB)
	if resB["email"] != emailB {
		t.Fatalf("expected Bob's email %s, got %v", emailB, resB["email"])
	}

	// Complete isolation: Cookies are completely separate and cannot read each other's identities
	if resA["id"] == resB["id"] {
		t.Fatal("Account isolation violated: Alice and Bob have identical IDs")
	}
}

func TestWebSocketUpgradeThroughCompressMiddlewareAndMaskedFrames(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	cfg := &config.Config{
		Env:            "development",
		AllowedOrigins: []string{"http://localhost:5173"},
		TrustedProxies: []string{"127.0.0.1", "::1", "localhost"},
	}

	authSvc := auth.NewService(database, 10, 5)
	defer authSvc.Close()
	ticketStore := messaging.NewTicketStore(60 * time.Second)
	defer ticketStore.Close()
	hub := messaging.NewHub()

	r := chi.NewRouter()
	r.Use(chimw.RequestID)
	r.Use(middleware.TrustedRealIP(cfg.TrustedProxies))
	r.Use(chimw.Logger)
	r.Use(chimw.Recoverer)
	r.Use(chimw.Compress(5))
	r.Use(middleware.CORS(cfg.AllowedOrigins))
	r.Use(middleware.CSRF(cfg.AllowedOrigins))
	r.Use(middleware.SecurityHeaders)

	wsUpgrader := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			return r.Header.Get("Origin") == "http://localhost:5173"
		},
	}
	r.Get("/api/v1/ws", handleWebSocket(ticketStore, authSvc, hub, wsUpgrader))

	srv := httptest.NewServer(r)
	defer srv.Close()

	suffix := time.Now().UnixNano()
	userID := createVerifiedUser(
		t,
		database,
		fmt.Sprintf("ws-compat-%d@example.com", suffix),
		fmt.Sprintf("wscompat%d", suffix%1000000),
		"SecurePass123!@#",
	)
	defer hub.DisconnectUser(userID)

	sess, err := authSvc.CreateSession(context.Background(), userID)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	// 1. Verify non-WebSocket Upgrade request fails cleanly with 426 Upgrade Required.
	badTicket, err := ticketStore.CreateSessionTicket(userID, sess.ID, sess.ExpiresAt)
	if err != nil {
		t.Fatalf("CreateTicket for upgrade check failed: %v", err)
	}
	badReq, err := http.NewRequest("GET", srv.URL+"/api/v1/ws?ticket="+url.QueryEscape(badTicket), nil)
	if err != nil {
		t.Fatalf("NewRequest failed: %v", err)
	}
	badReq.Header.Set("Origin", "http://localhost:5173")
	badReq.Header.Set("Connection", "Upgrade")
	badReq.Header.Set("Upgrade", "h2c")
	badResp, err := srv.Client().Do(badReq)
	if err != nil {
		t.Fatalf("Do bad upgrade request failed: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("expected HTTP 426 Upgrade Required for non-websocket Upgrade header, got %d", badResp.StatusCode)
	}

	// 2. Verify WebSocket upgrade succeeds through Chi Compress/Logger/CORS/CSRF/SecurityHeaders.
	ticket, err := ticketStore.CreateSessionTicket(userID, sess.ID, sess.ExpiresAt)
	if err != nil {
		t.Fatalf("CreateTicket failed: %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/ws?ticket=" + url.QueryEscape(ticket)
	reqHeaders := http.Header{
		"Origin":          []string{"http://localhost:5173"},
		"Accept-Encoding": []string{"gzip, deflate"},
	}
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, reqHeaders)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("websocket Dial through Compress middleware failed (status=%d): %v", status, err)
	}
	defer conn.Close()

	// 3. Verify masked client control frames and masked client text frames round-trip with live Hub.
	pongCh := make(chan string, 1)
	conn.SetPongHandler(func(appData string) error {
		select {
		case pongCh <- appData:
		default:
		}
		return nil
	})

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	readErrCh := make(chan error, 1)
	evtCh := make(chan messaging.Event, 4)
	doneCh := make(chan struct{})
	defer close(doneCh)

	go func() {
		for {
			var evt messaging.Event
			if err := conn.ReadJSON(&evt); err != nil {
				select {
				case readErrCh <- err:
				default:
				}
				return
			}
			select {
			case evtCh <- evt:
			case <-doneCh:
				return
			}
		}
	}()

	if err := conn.WriteControl(websocket.PingMessage, []byte("mask-check"), time.Now().Add(2*time.Second)); err != nil {
		t.Fatalf("WriteControl Ping failed: %v", err)
	}
	if err := conn.WriteJSON(messaging.Event{
		Type:    messaging.EventPresence,
		Payload: map[string]any{"probe": "client-masked"},
	}); err != nil {
		t.Fatalf("client masked WriteJSON failed: %v", err)
	}

	select {
	case pongData := <-pongCh:
		if pongData != "mask-check" {
			t.Fatalf("expected pong payload %q, got %q", "mask-check", pongData)
		}
	case err := <-readErrCh:
		t.Fatalf("websocket read loop exited before Pong: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Pong response to masked client Ping")
	}

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(3 * time.Second)
	for {
		hub.SendToUser(userID, messaging.Event{
			Type:    messaging.EventPresence,
			Payload: map[string]any{"status": "connected"},
		})
		select {
		case evt := <-evtCh:
			if evt.Type != messaging.EventPresence {
				t.Fatalf("expected event type %q, got %q", messaging.EventPresence, evt.Type)
			}
			return
		case err := <-readErrCh:
			t.Fatalf("websocket read loop exited before server push event: %v", err)
		case <-deadline:
			t.Fatal("timed out waiting for Hub SendToUser event")
		case <-ticker.C:
		}
	}
}
