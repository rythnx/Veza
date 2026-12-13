package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/crypto"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/email"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
	"github.com/rythnx/Veza/backend/internal/middleware"
)

type queryFn func(query string, args []driver.NamedValue) (driver.Rows, error)

type mockDriver struct {
	mu sync.Mutex
	fn queryFn
}

func (d *mockDriver) Open(name string) (driver.Conn, error) {
	return &mockConn{driver: d}, nil
}

type mockConn struct {
	driver *mockDriver
}

func (c *mockConn) Prepare(query string) (driver.Stmt, error) {
	return &mockStmt{conn: c, query: query}, nil
}

func (c *mockConn) Close() error { return nil }

func (c *mockConn) Begin() (driver.Tx, error) {
	return &mockTx{}, nil
}

func (c *mockConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.driver.mu.Lock()
	fn := c.driver.fn
	c.driver.mu.Unlock()
	if fn != nil {
		return fn(query, args)
	}
	return nil, sql.ErrNoRows
}

type mockStmt struct {
	conn  *mockConn
	query string
}

func (s *mockStmt) Close() error  { return nil }
func (s *mockStmt) NumInput() int { return -1 }
func (s *mockStmt) Exec(args []driver.Value) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}
func (s *mockStmt) Query(args []driver.Value) (driver.Rows, error) {
	named := make([]driver.NamedValue, len(args))
	for i, v := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return s.conn.QueryContext(context.Background(), s.query, named)
}

type mockTx struct{}

func (t *mockTx) Commit() error   { return nil }
func (t *mockTx) Rollback() error { return nil }

type sliceRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *sliceRows) Columns() []string { return r.cols }
func (r *sliceRows) Close() error      { return nil }
func (r *sliceRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	for i, v := range r.rows[r.idx] {
		dest[i] = v
	}
	r.idx++
	return nil
}

var (
	testDriverOnce sync.Once
	mockDrv        = &mockDriver{}
)

func newTestMockDB(t *testing.T) (*db.DB, func(queryFn)) {
	testDriverOnce.Do(func() {
		sql.Register("security_mock_driver", mockDrv)
	})
	sqlDB, err := sql.Open("security_mock_driver", "")
	if err != nil {
		t.Fatalf("failed to open mock db: %v", err)
	}
	setHandler := func(fn queryFn) {
		mockDrv.mu.Lock()
		mockDrv.fn = fn
		mockDrv.mu.Unlock()
	}
	return &db.DB{DB: sqlDB}, setHandler
}

// TestIDORFileDownloadByNonOwnerReturns403 tests that when User A attempts to
// download a file owned by User B (which is not in a shared conversation and not an avatar),
// the handleGetFile HTTP handler strictly returns HTTP 403 Forbidden.
func TestIDORFileDownloadByNonOwnerReturns403(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)

	callerID := uuid.New()
	targetFileID := uuid.New()
	victimOwnerID := uuid.New() // Non-owner

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		// First query: fetch file record from files table
		if strings.Contains(query, "FROM files WHERE id = $1") {
			return &sliceRows{
				cols: []string{
					"id", "owner_id", "conversation_id", "original_name", "mime_type", "size_bytes",
					"is_view_once", "consumed_at", "consumed_by",
					"provider", "drive_file_id", "drive_folder_id", "internal_filename",
					"checksum", "storage_category", "github_path", "created_at", "status",
				},
				rows: [][]driver.Value{
					{
						targetFileID.String(),
						victimOwnerID.String(),
						nil, // conversation_id is nil
						"confidential_payroll.pdf",
						"application/pdf",
						int64(2048),
						false,
						nil,
						nil,
						"gdrive",
						"mock-drive-id",
						"mock-folder-id",
						"blob.enc",
						"mockchecksum",
						"attachments",
						"uploads/victim/blob.enc",
						time.Now(),
						"active",
					},
				},
			}, nil
		}
		// Attachment or avatar authorization existence checks
		if strings.Contains(query, "SELECT EXISTS(") {
			return &sliceRows{
				cols: []string{"exists"},
				rows: [][]driver.Value{{false}},
			}, nil
		}
		return nil, sql.ErrNoRows
	})

	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(mockDB, store, "Veza-Cloud", "root-id")
	filesSvc := files.NewService(mockDB, store, folderMgr, 25*1024*1024)
	handler := handleGetFile(filesSvc, nil, nil)

	req := httptest.NewRequest("GET", "/api/v1/files/"+targetFileID.String(), nil)
	// Inject caller (User A) into context
	callerUser := &auth.User{ID: callerID, Username: "attacker", Email: "attacker@test.local"}
	ctx := middleware.ContextWithUser(req.Context(), callerUser)

	// Inject chi URL param
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("fileID", targetFileID.String())
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("IDOR VULNERABILITY: expected HTTP 403 Forbidden on non-owner file download, got %d. Body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "access denied") {
		t.Errorf("expected error message 'access denied', got: %s", rec.Body.String())
	}
}

// TestUnauthorizedConversationAccessReturns403 tests that when User A attempts to
// access messages in a conversation where they are not a participant,
// handleGetMessages strictly returns HTTP 403 Forbidden.
func TestUnauthorizedConversationAccessReturns403(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)

	callerID := uuid.New()
	targetConvID := uuid.New()

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		// assertParticipant query checks if caller is in participant_a or participant_b
		if strings.Contains(query, "FROM conversations") && strings.Contains(query, "EXISTS") {
			return &sliceRows{
				cols: []string{"exists"},
				rows: [][]driver.Value{{false}}, // Not a participant!
			}, nil
		}
		return nil, sql.ErrNoRows
	})

	msgSvc := messaging.NewService(mockDB, nil)
	handler := handleGetMessages(msgSvc)

	req := httptest.NewRequest("GET", "/api/v1/conversations/"+targetConvID.String()+"/messages", nil)
	callerUser := &auth.User{ID: callerID, Username: "snoop", Email: "snoop@test.local"}
	ctx := middleware.ContextWithUser(req.Context(), callerUser)

	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("convID", targetConvID.String())
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("IDOR VULNERABILITY: expected HTTP 403 Forbidden on unauthorized conversation messages access, got %d. Body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "not a participant in this conversation") {
		t.Errorf("expected error message 'not a participant in this conversation', got: %s", rec.Body.String())
	}
}

// TestUnauthorizedConversationMarkReadReturns403 tests that when a non-participant
// attempts to mark a conversation as read, handleMarkRead strictly returns HTTP 403 Forbidden.
func TestUnauthorizedConversationMarkReadReturns403(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)

	callerID := uuid.New()
	targetConvID := uuid.New()

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "FROM conversations") && strings.Contains(query, "EXISTS") {
			return &sliceRows{
				cols: []string{"exists"},
				rows: [][]driver.Value{{false}}, // Not a participant!
			}, nil
		}
		return nil, sql.ErrNoRows
	})

	msgSvc := messaging.NewService(mockDB, nil)
	handler := handleMarkRead(msgSvc)

	req := httptest.NewRequest("POST", "/api/v1/conversations/"+targetConvID.String()+"/messages/read", nil)
	callerUser := &auth.User{ID: callerID, Username: "intruder", Email: "intruder@test.local"}
	ctx := middleware.ContextWithUser(req.Context(), callerUser)

	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("convID", targetConvID.String())
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("IDOR VULNERABILITY: expected HTTP 403 Forbidden on unauthorized mark read, got %d. Body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "not a participant in this conversation") {
		t.Errorf("expected error message 'not a participant in this conversation', got: %s", rec.Body.String())
	}
}

// TestUploadPrekeysMissingSigningKeyRejected verifies that uploading prekeys without identity_signing_key returns HTTP 400.
func TestUploadPrekeysMissingSigningKeyRejected(t *testing.T) {
	mockDB, _ := newTestMockDB(t)
	cryptoSvc := crypto.NewService(mockDB)
	handler := handleUploadPrekeys(cryptoSvc)

	callerID := uuid.New()
	callerUser := &auth.User{ID: callerID, Username: "alice", Email: "alice@test.local"}

	// JSON payload missing identity_signing_key
	body := `{"identity_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","signed_prekey_public":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","signed_prekey_sig":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}`
	req := httptest.NewRequest("POST", "/api/v1/crypto/prekeys", strings.NewReader(body))
	ctx := middleware.ContextWithUser(req.Context(), callerUser)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 Bad Request when identity_signing_key is missing, got %d. Body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "identity_signing_key") {
		t.Errorf("expected error to mention identity_signing_key, got: %s", rec.Body.String())
	}
}

// TestReplaceIdentityMissingPasswordUnauthorized verifies that replacing identity without password returns HTTP 401.
func TestReplaceIdentityMissingPasswordUnauthorized(t *testing.T) {
	mockDB, _ := newTestMockDB(t)
	cryptoSvc := crypto.NewService(mockDB)
	authSvc := auth.NewService(mockDB, 10, 5)
	handler := handleReplaceIdentity(cryptoSvc, authSvc)

	callerID := uuid.New()
	callerUser := &auth.User{ID: callerID, Username: "alice", Email: "alice@test.local"}

	// Missing password in replace request
	body := `{"identity_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","identity_signing_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","signed_prekey_public":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","signed_prekey_sig":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}`
	req := httptest.NewRequest("POST", "/api/v1/crypto/identity/replace", strings.NewReader(body))
	ctx := middleware.ContextWithUser(req.Context(), callerUser)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 Unauthorized when password is missing for identity replacement, got %d. Body: %s", rec.Code, rec.Body.String())
	}
}

// TestWSTicketIssuanceAndSingleUseConsumption tests ticket generation, single-use consumption, and replay protection.
func TestWSTicketIssuanceAndSingleUseConsumption(t *testing.T) {
	ticketStore := messaging.NewTicketStore(time.Minute)
	defer ticketStore.Close()

	handler := handleCreateWSTicket(ticketStore)

	callerID := uuid.New()
	callerUser := &auth.User{ID: callerID, Username: "alice", Email: "alice@test.local"}

	// 1. Issue ticket
	req := httptest.NewRequest("POST", "/api/v1/ws/ticket", nil)
	ctx := middleware.ContextWithUser(req.Context(), callerUser)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 issuing ticket, got %d. Body: %s", rec.Code, rec.Body.String())
	}

	var res struct {
		Ticket    string `json:"ticket"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&res); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(res.Ticket) != 64 {
		t.Fatalf("expected 64 hex characters for ticket, got: %s", res.Ticket)
	}

	// 2. Consume ticket
	uID, err := ticketStore.ConsumeTicket(res.Ticket)
	if err != nil {
		t.Fatalf("expected ticket consumption to succeed, got: %v", err)
	}
	if uID != callerID {
		t.Fatalf("expected ticket bound to %s, got %s", callerID, uID)
	}

	// 3. Replay attack: consuming ticket a 2nd time MUST fail
	_, err = ticketStore.ConsumeTicket(res.Ticket)
	if err != messaging.ErrTicketReplayed {
		t.Fatalf("expected ErrTicketReplayed on reuse, got: %v", err)
	}
}

// TestWebSocketRejectsQueryToken verifies that passing session token in query parameter is rejected.
func TestWebSocketRejectsQueryToken(t *testing.T) {
	ticketStore := messaging.NewTicketStore(time.Minute)
	defer ticketStore.Close()

	mockDB, _ := newTestMockDB(t)
	authSvc := auth.NewService(mockDB, 10, 5)
	hub := messaging.NewHub()
	upgrader := websocket.Upgrader{}

	handler := handleWebSocket(ticketStore, authSvc, hub, upgrader)

	req := httptest.NewRequest("GET", "/api/v1/ws?token=raw_session_token_12345", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 Unauthorized when token passed in query parameter, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "disallowed") {
		t.Errorf("expected error message to explain query tokens are disallowed, got: %s", rec.Body.String())
	}
}

// TestSecurityHeadersMiddleware verifies that HTTP security headers, HSTS and strict CSP are applied.
func TestSecurityHeadersMiddleware(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	handler := middleware.SecurityHeaders(inner)

	// 1. HTTP request without TLS
	reqHTTP := httptest.NewRequest("GET", "/test", nil)
	recHTTP := httptest.NewRecorder()
	handler.ServeHTTP(recHTTP, reqHTTP)

	if recHTTP.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("expected X-Content-Type-Options: nosniff, got: %s", recHTTP.Header().Get("X-Content-Type-Options"))
	}
	if recHTTP.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("expected X-Frame-Options: DENY, got: %s", recHTTP.Header().Get("X-Frame-Options"))
	}
	if recHTTP.Header().Get("Strict-Transport-Security") != "" {
		t.Errorf("expected no HSTS on plain HTTP request, got: %s", recHTTP.Header().Get("Strict-Transport-Security"))
	}
	csp := recHTTP.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "connect-src 'self'") {
		t.Errorf("expected CSP connect-src 'self', got: %s", csp)
	}
	if !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("expected CSP frame-ancestors 'none', got: %s", csp)
	}

	// 2. HTTPS request via X-Forwarded-Proto
	reqHTTPS := httptest.NewRequest("GET", "/test", nil)
	reqHTTPS.Header.Set("X-Forwarded-Proto", "https")
	recHTTPS := httptest.NewRecorder()
	handler.ServeHTTP(recHTTPS, reqHTTPS)

	hsts := recHTTPS.Header().Get("Strict-Transport-Security")
	if !strings.Contains(hsts, "max-age=") || !strings.Contains(hsts, "includeSubDomains") {
		t.Errorf("expected HSTS header with max-age and includeSubDomains on HTTPS, got: %s", hsts)
	}
}

// TestRegisterSMTPUnconfiguredInProductionFailsClosed tests that registration in production returns 503
// when the email service is not configured, instead of falsely claiming an email was sent.
func TestRegisterSMTPUnconfiguredInProductionFailsClosed(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)
	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "INSERT INTO users") {
			return &sliceRows{
				cols: []string{"id", "username", "email", "display_name", "tagline", "is_verified", "created_at", "updated_at"},
				rows: [][]driver.Value{
					{uuid.New().String(), "alice", "alice@test.local", "Alice", "", false, time.Now(), time.Now()},
				},
			}, nil
		}
		if strings.Contains(query, "INSERT INTO email_verifications") {
			return &sliceRows{cols: []string{"id"}, rows: [][]driver.Value{}}, nil
		}
		return nil, sql.ErrNoRows
	})

	authSvc := auth.NewService(mockDB, 10, 5)
	unconfiguredMailer := email.NewMailer("", 0, "", "", "") // IsConfigured() == false
	devMode := false

	handler := handleRegister(authSvc, unconfiguredMailer, devMode)

	body := `{"username":"alicesecure","email":"alice@test.local","password":"SecurePassword123!","display_name":"Alice"}`
	req := httptest.NewRequest("POST", "/api/v1/auth/register", strings.NewReader(body))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 Service Unavailable when mailer is unconfigured in production, got %d. Body: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "Check your email") {
		t.Errorf("must never falsely tell user email was sent when mailer is unconfigured")
	}
}

// TestAuthnRejectsQueryTokenForAPI verifies that generic API endpoints protected by authn.Required
// strictly reject query parameter tokens (?token=...) and only accept Authorization: Bearer headers.
func TestAuthnRejectsQueryTokenForAPI(t *testing.T) {
	mockDB, _ := newTestMockDB(t)
	authSvc := auth.NewService(mockDB, 10, 5)
	authn := middleware.NewAuthn(authSvc)

	protectedHandler := authn.Required(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	// 1. Attempt access with ?token= query parameter (MUST be rejected with 401)
	reqQuery := httptest.NewRequest("GET", "/api/v1/users/me?token=raw_session_token_12345", nil)
	recQuery := httptest.NewRecorder()
	protectedHandler.ServeHTTP(recQuery, reqQuery)

	if recQuery.Code != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 Unauthorized when passing session token in query parameter, got %d", recQuery.Code)
	}

	// 2. Attempt access without any token (MUST be rejected with 401)
	reqNoAuth := httptest.NewRequest("GET", "/api/v1/users/me", nil)
	recNoAuth := httptest.NewRecorder()
	protectedHandler.ServeHTTP(recNoAuth, reqNoAuth)

	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 Unauthorized when missing Authorization header, got %d", recNoAuth.Code)
	}
}

// TestForgotPasswordSMTPFailureInProduction verifies that forgot-password returns 503 when mailer fails in prod.
func TestForgotPasswordSMTPFailureInProduction(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)
	targetEmail := "bob@test.local"
	targetUserID := uuid.New()

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "SELECT id, username, email, display_name FROM users") {
			return &sliceRows{
				cols: []string{"id", "username", "email", "display_name"},
				rows: [][]driver.Value{
					{targetUserID.String(), "bob", targetEmail, "Bob"},
				},
			}, nil
		}
		if strings.Contains(query, "SELECT created_at FROM email_verifications") {
			return &sliceRows{cols: []string{"created_at"}, rows: [][]driver.Value{}}, nil
		}
		if strings.Contains(strings.ToLower(query), "count(*)") {
			return &sliceRows{cols: []string{"count"}, rows: [][]driver.Value{{int64(0)}}}, nil
		}
		if strings.Contains(query, "UPDATE email_verifications") {
			return &sliceRows{cols: []string{"id"}, rows: [][]driver.Value{}}, nil
		}
		if strings.Contains(query, "INSERT INTO email_verifications") {
			return &sliceRows{cols: []string{"id"}, rows: [][]driver.Value{}}, nil
		}
		return nil, sql.ErrNoRows
	})

	authSvc := auth.NewService(mockDB, 10, 5)
	unconfiguredMailer := email.NewMailer("", 0, "", "", "") // IsConfigured() == false
	devMode := false

	handler := handleForgotPassword(authSvc, unconfiguredMailer, devMode)

	body := `{"email":"bob@test.local"}`
	req := httptest.NewRequest("POST", "/api/v1/auth/forgot-password", strings.NewReader(body))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 Service Unavailable when mailer is unconfigured in production, got %d. Body: %s", rec.Code, rec.Body.String())
	}
}
