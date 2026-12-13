package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/config"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
	"github.com/rythnx/Veza/backend/internal/middleware"
)

func TestVEZA004_ExportMethodCSRFAndAuthorizationEnforcement(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	cfg := &config.Config{
		Env:            "development",
		AllowedOrigins: []string{"http://localhost:5173"},
		TrustedProxies: []string{"127.0.0.1", "::1", "localhost"},
	}

	authSvc := auth.NewService(database, 10, 5)
	defer authSvc.Close()
	mockStore := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, mockStore, "Veza-Cloud", "")
	filesSvc := files.NewService(database, mockStore, folderMgr, 10*1024*1024)

	r := chi.NewRouter()
	r.Use(middleware.CORS(cfg.AllowedOrigins))
	r.Use(middleware.CSRF(cfg.AllowedOrigins))
	authn := middleware.NewAuthenticator(authSvc)
	exportLimiter := middleware.RateLimitWithProxies(120, time.Minute, cfg.TrustedProxies)

	r.Route("/api/v1/conversations/{convID}", func(r chi.Router) {
		r.Use(authn.Required)
		r.With(exportLimiter).Post("/export", handleExportChatArchive(filesSvc))
	})
	r.With(authn.Optional).Get("/api/v1/files/{fileID}", handleGetFile(filesSvc, nil, nil))

	suffix := time.Now().UnixNano()
	u1 := createVerifiedUser(t, database, fmt.Sprintf("exp1-%d@example.com", suffix), fmt.Sprintf("exp1_%d", suffix%1000000), "SecurePass123!@#")
	u2 := createVerifiedUser(t, database, fmt.Sprintf("exp2-%d@example.com", suffix), fmt.Sprintf("exp2_%d", suffix%1000000), "SecurePass123!@#")
	outsider := createVerifiedUser(t, database, fmt.Sprintf("exp3-%d@example.com", suffix), fmt.Sprintf("exp3_%d", suffix%1000000), "SecurePass123!@#")

	sess1, err := authSvc.CreateSession(context.Background(), u1)
	if err != nil {
		t.Fatalf("CreateSession u1: %v", err)
	}
	sess2, err := authSvc.CreateSession(context.Background(), u2)
	if err != nil {
		t.Fatalf("CreateSession u2: %v", err)
	}
	sessOut, err := authSvc.CreateSession(context.Background(), outsider)
	if err != nil {
		t.Fatalf("CreateSession outsider: %v", err)
	}

	msgSvc := messaging.NewService(database, nil)
	conv, err := msgSvc.GetOrCreateConversation(context.Background(), u1, u2)
	if err != nil {
		t.Fatalf("GetOrCreateConversation: %v", err)
	}

	// Insert active + deleted + expired messages
	_, err = database.Exec(`
		INSERT INTO messages (id, conversation_id, sender_id, ciphertext, deleted_for_all, expires_at)
		VALUES
			($1, $2, $3, 'active_ct', FALSE, NULL),
			($4, $2, $3, 'deleted_ct', TRUE, NULL),
			($5, $2, $3, 'expired_ct', FALSE, NOW() - INTERVAL '1 minute')
	`, uuid.New(), conv.ID, u1, uuid.New(), uuid.New())
	if err != nil {
		t.Fatalf("insert test messages: %v", err)
	}

	// 1. GET /export MUST NOT exist (405 Method Not Allowed or 404)
	getReq := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/conversations/%s/export", conv.ID), nil)
	getReq.AddCookie(&http.Cookie{Name: "veza_session", Value: sess1.Token})
	getRec := httptest.NewRecorder()
	r.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed && getRec.Code != http.StatusNotFound {
		t.Fatalf("GET /export must be rejected with 405/404, got %d", getRec.Code)
	}

	// 2. Cross-origin POST /export MUST fail CSRF (403)
	csrfReq := httptest.NewRequest("POST", fmt.Sprintf("/api/v1/conversations/%s/export", conv.ID), nil)
	csrfReq.Header.Set("Origin", "https://attacker.example")
	csrfReq.AddCookie(&http.Cookie{Name: "veza_session", Value: sess1.Token})
	csrfRec := httptest.NewRecorder()
	r.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST /export must return 403, got %d", csrfRec.Code)
	}

	// 3. Outsider POST /export with valid origin MUST return 403
	outReq := httptest.NewRequest("POST", fmt.Sprintf("/api/v1/conversations/%s/export", conv.ID), nil)
	outReq.Header.Set("Origin", "http://localhost:5173")
	outReq.AddCookie(&http.Cookie{Name: "veza_session", Value: sessOut.Token})
	outRec := httptest.NewRecorder()
	r.ServeHTTP(outRec, outReq)
	if outRec.Code != http.StatusForbidden {
		t.Fatalf("non-participant POST /export must return 403, got %d", outRec.Code)
	}

	// 4. Legitimate participant POST /export succeeds and only includes active non-deleted/non-expired message
	okReq := httptest.NewRequest("POST", fmt.Sprintf("/api/v1/conversations/%s/export", conv.ID), nil)
	okReq.Header.Set("Origin", "http://localhost:5173")
	okReq.AddCookie(&http.Cookie{Name: "veza_session", Value: sess1.Token})
	okRec := httptest.NewRecorder()
	r.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("participant POST /export expected 200, got %d (%s)", okRec.Code, okRec.Body.String())
	}
	var meta files.ArchiveMetadata
	if err := json.Unmarshal(okRec.Body.Bytes(), &meta); err != nil {
		t.Fatalf("decode export metadata: %v", err)
	}
	if meta.MessageCount != 1 {
		t.Fatalf("expected exactly 1 active message in export, got %d", meta.MessageCount)
	}

	// 5. ADV-003: Exported archive file endpoint MUST be strictly private to exporting user u1!
	// Other conversation participant u2 MUST be denied (403), outsider denied (403), anonymous denied (403).
	for name, cookieTok := range map[string]string{
		"other_participant_u2": sess2.Token,
		"outsider":             sessOut.Token,
		"anonymous":            "",
	} {
		dlReq := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/files/%s", meta.ArchiveFileID), nil)
		if cookieTok != "" {
			dlReq.AddCookie(&http.Cookie{Name: "veza_session", Value: cookieTok})
		}
		dlRec := httptest.NewRecorder()
		r.ServeHTTP(dlRec, dlReq)
		if dlRec.Code != http.StatusForbidden {
			t.Fatalf("ADV-003 (%s): expected 403 Forbidden downloading u1's archive, got %d (%s)", name, dlRec.Code, dlRec.Body.String())
		}
	}

	// Exporting owner u1 succeeds -> 200 OK with archive JSON
	ownerDLReq := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/files/%s", meta.ArchiveFileID), nil)
	ownerDLReq.AddCookie(&http.Cookie{Name: "veza_session", Value: sess1.Token})
	ownerDLRec := httptest.NewRecorder()
	r.ServeHTTP(ownerDLRec, ownerDLReq)
	if ownerDLRec.Code != http.StatusOK {
		t.Fatalf("ADV-003 (owner u1): expected 200 OK downloading own archive, got %d (%s)", ownerDLRec.Code, ownerDLRec.Body.String())
	}
	var dlArch files.ChatHistoryArchive
	if err := json.Unmarshal(ownerDLRec.Body.Bytes(), &dlArch); err != nil || dlArch.ExportedBy != u1 || len(dlArch.Messages) != 1 {
		t.Fatalf("ADV-003: unexpected downloaded archive content: err=%v arch=%+v", err, dlArch)
	}
}
