package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
	"github.com/rythnx/Veza/backend/internal/middleware"
)

func TestGroupConversationCreationValidation(t *testing.T) {
	mockDB, _ := newTestMockDB(t)
	hub := messaging.NewHub()
	svc := messaging.NewService(mockDB, hub)

	handler := handleCreateGroupConversation(svc)

	// Caller user
	caller := &auth.User{
		ID:       uuid.New(),
		Username: "alice",
		Email:    "alice@test.local",
	}

	// 1. Missing title
	req := httptest.NewRequest("POST", "/api/v1/conversations/group", strings.NewReader(`{"title":"","participant_ids":["`+uuid.New().String()+`"]}`))
	req = req.WithContext(middleware.ContextWithUser(req.Context(), caller))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty title, got %d", rec.Code)
	}

	// 2. Missing participants
	req2 := httptest.NewRequest("POST", "/api/v1/conversations/group", strings.NewReader(`{"title":"Secret Club","participant_ids":[]}`))
	req2 = req2.WithContext(middleware.ContextWithUser(req2.Context(), caller))
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty participants, got %d", rec2.Code)
	}
}

func TestDeleteMessageForEveryonePermissions(t *testing.T) {
	mockDB, setQueryHandler := newTestMockDB(t)
	hub := messaging.NewHub()
	svc := messaging.NewService(mockDB, hub)

	callerID := uuid.New()
	senderID := uuid.New() // Different user is the sender
	convID := uuid.New()
	msgID := uuid.New()

	setQueryHandler(func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "FROM conversations") {
			return &sliceRows{
				cols: []string{"is_group", "participant_a", "participant_b"},
				rows: [][]driver.Value{{false, callerID.String(), senderID.String()}},
			}, nil
		}
		// assertParticipant check
		if strings.Contains(query, "SELECT EXISTS(") {
			return &sliceRows{
				cols: []string{"exists"},
				rows: [][]driver.Value{{true}},
			}, nil
		}
		// SELECT sender_id FROM messages
		if strings.Contains(query, "SELECT sender_id FROM messages") {
			return &sliceRows{
				cols: []string{"sender_id"},
				rows: [][]driver.Value{{senderID.String()}},
			}, nil
		}
		return nil, sql.ErrNoRows
	})

	handler := handleDeleteMessage(svc)

	r := chi.NewRouter()
	r.Delete("/conversations/{convID}/messages/{msgID}", handler)

	req := httptest.NewRequest("DELETE", "/conversations/"+convID.String()+"/messages/"+msgID.String()+"?scope=everyone", nil)
	caller := &auth.User{ID: callerID, Username: "bob", Email: "bob@test.local"}
	req = req.WithContext(middleware.ContextWithUser(req.Context(), caller))
	rec := httptest.NewRecorder()

	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when non-sender deletes for everyone, got %d. Body: %s", rec.Code, rec.Body.String())
	}
}

func TestConsumeViewOnceHandler(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "")
	filesSvc := files.NewService(database, store, folderMgr, 50*1024*1024)

	nano := time.Now().UnixNano()
	callerID := uuid.New() // recipient
	ownerID := uuid.New()  // sender
	for idx, uid := range []uuid.UUID{ownerID, callerID} {
		uname := fmt.Sprintf("v11_vo_%d_%d", nano, idx)
		if _, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', 'VO', TRUE)
		`, uid, uname, uname+"@veza.test"); err != nil {
			t.Fatalf("insert user %d: %v", idx, err)
		}
	}

	conv, err := msgSvc.GetOrCreateConversation(ctx, ownerID, callerID)
	if err != nil {
		t.Fatalf("GetOrCreateConversation: %v", err)
	}

	jpgBytes := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01}
	recFile, err := filesSvc.UploadStream(ctx, ownerID, &conv.ID, "photo.jpg", bytes.NewReader(jpgBytes), int64(len(jpgBytes)), "image/jpeg", true, gdrive.CategoryAttachments)
	if err != nil {
		t.Fatalf("upload view-once: %v", err)
	}

	handler := handleConsumeViewOnce(filesSvc, msgSvc, hub)

	r := chi.NewRouter()
	r.Post("/files/{fileID}/consume", handler)

	// First consumption: success + issued grant
	req := httptest.NewRequest("POST", "/files/"+recFile.ID.String()+"/consume", nil)
	caller := &auth.User{ID: callerID, Username: "alice", Email: "alice@test.local"}
	req = req.WithContext(middleware.ContextWithUser(req.Context(), caller))
	rec := httptest.NewRecorder()

	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on first view once consumption, got %d. Body: %s", rec.Code, rec.Body.String())
	}
	var res struct {
		Status        string `json:"status"`
		DownloadGrant string `json:"download_grant"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode consume response: %v", err)
	}
	if res.Status != "consumed" || res.DownloadGrant == "" {
		t.Fatalf("expected consumed status and download_grant, got %+v", res)
	}

	// Second consumption attempt enforced by PostgreSQL: 410 Gone
	req2 := httptest.NewRequest("POST", "/files/"+recFile.ID.String()+"/consume", nil)
	req2 = req2.WithContext(middleware.ContextWithUser(req2.Context(), caller))
	rec2 := httptest.NewRecorder()

	r.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone on already consumed view once file, got %d. Body: %s", rec2.Code, rec2.Body.String())
	}
}
