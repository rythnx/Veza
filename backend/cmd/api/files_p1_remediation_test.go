package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/middleware"
)

func TestFilesP1Remediation(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "")
	filesSvc := files.NewService(database, store, folderMgr, 25*1024*1024)

	createUser := func(prefix string) uuid.UUID {
		uID := uuid.New()
		uname := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano()%10000000)
		email := fmt.Sprintf("%s@veza.test", uname)
		_, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', $4, TRUE)
		`, uID, uname, email, uname)
		if err != nil {
			t.Fatalf("Failed to create user %s: %v", prefix, err)
		}
		return uID
	}

	alice := createUser("alice_file_p1")
	bob := createUser("bob_file_p1")

	insertFileRecord := func(ownerID uuid.UUID, convID *uuid.UUID, originalName, mimeType string) uuid.UUID {
		fID := uuid.New()
		ghPath := fmt.Sprintf("uploads/%s/%s/%s", ownerID.String(), fID.String(), originalName)
		_, err := database.ExecContext(ctx, `
			INSERT INTO files (id, owner_id, conversation_id, original_name, mime_type, size_bytes, github_path, created_at)
			VALUES ($1, $2, $3, $4, $5, 1024, $6, now())
		`, fID, ownerID, convID, originalName, mimeType, ghPath)
		if err != nil {
			t.Fatalf("Failed to insert file record: %v", err)
		}
		return fID
	}

	// ─── 1. SetAvatar Validations ───────────────────────────────────────────────
	t.Run("SetAvatar Non-Existent File Rejection", func(t *testing.T) {
		nonExistentID := uuid.New()
		err := filesSvc.SetAvatar(ctx, alice, nonExistentID)
		if !errors.Is(err, files.ErrFileNotFound) {
			t.Fatalf("expected ErrFileNotFound, got: %v", err)
		}
	})

	t.Run("SetAvatar Cross-User Ownership Rejection", func(t *testing.T) {
		bobFile := insertFileRecord(bob, nil, "bob_img.png", "image/png")
		// Alice attempts to claim Bob's file as her avatar
		err := filesSvc.SetAvatar(ctx, alice, bobFile)
		if !errors.Is(err, files.ErrAccessDenied) {
			t.Fatalf("expected ErrAccessDenied when setting another user's file as avatar, got: %v", err)
		}
	})

	t.Run("SetAvatar Conversation Attachment Rejection", func(t *testing.T) {
		convID := uuid.New()
		_, err := database.ExecContext(ctx, `
			INSERT INTO conversations (id, is_group, participant_a, participant_b)
			VALUES ($1, FALSE, $2, $3)
		`, convID, alice, bob)
		if err != nil {
			t.Fatalf("failed to create conversation: %v", err)
		}

		convFile := insertFileRecord(alice, &convID, "alice_attachment.png", "image/png")
		// Alice attempts to set private conversation attachment as public avatar
		err = filesSvc.SetAvatar(ctx, alice, convFile)
		if !errors.Is(err, files.ErrAccessDenied) {
			t.Fatalf("expected ErrAccessDenied when setting conversation attachment as avatar, got: %v", err)
		}
	})

	t.Run("SetAvatar Non-Image File Type Rejection", func(t *testing.T) {
		pdfFile := insertFileRecord(alice, nil, "document.pdf", "application/pdf")
		err := filesSvc.SetAvatar(ctx, alice, pdfFile)
		if !errors.Is(err, files.ErrNotAnImage) {
			t.Fatalf("expected ErrNotAnImage when setting PDF as avatar, got: %v", err)
		}
	})

	t.Run("SetAvatar Legitimate Avatar Success", func(t *testing.T) {
		validAvatar := insertFileRecord(alice, nil, "alice_new_avatar.jpg", "image/jpeg")
		err := filesSvc.SetAvatar(ctx, alice, validAvatar)
		if err != nil {
			t.Fatalf("expected successful SetAvatar, got: %v", err)
		}

		var currentAvatar *uuid.UUID
		err = database.QueryRowContext(ctx, `SELECT avatar_file_id FROM users WHERE id = $1`, alice).Scan(&currentAvatar)
		if err != nil || currentAvatar == nil || *currentAvatar != validAvatar {
			t.Fatalf("avatar_file_id was not updated correctly in database: %v, got %v", err, currentAvatar)
		}
	})

	// ─── 2. MIME Spoofing Rejections ──────────────────────────────────────────
	t.Run("UploadWithOptions HTML Injection Rejection", func(t *testing.T) {
		htmlPayload := []byte("<!DOCTYPE html><html><body><script>alert('xss')</script></body></html>")
		// Claiming image/png
		_, err := filesSvc.UploadWithOptions(ctx, alice, nil, "innocent.png", htmlPayload, "image/png", false)
		if !errors.Is(err, files.ErrInvalidFileType) {
			t.Fatalf("expected ErrInvalidFileType for HTML disguised as image/png, got: %v", err)
		}

		// Empty claimed MIME, but HTML content
		_, err = filesSvc.UploadWithOptions(ctx, alice, nil, "innocent.html", htmlPayload, "", false)
		if !errors.Is(err, files.ErrInvalidFileType) {
			t.Fatalf("expected ErrInvalidFileType for raw HTML, got: %v", err)
		}
	})

	t.Run("UploadWithOptions Signature Mismatch Rejection", func(t *testing.T) {
		randomBinary := []byte("this is not a real image at all 1234567890")
		_, err := filesSvc.UploadWithOptions(ctx, alice, nil, "fake.png", randomBinary, "image/png", false)
		if !errors.Is(err, files.ErrInvalidFileType) {
			t.Fatalf("expected ErrInvalidFileType for signature mismatch on image/png, got: %v", err)
		}

		_, err = filesSvc.UploadWithOptions(ctx, alice, nil, "fake.jpg", randomBinary, "image/jpeg", false)
		if !errors.Is(err, files.ErrInvalidFileType) {
			t.Fatalf("expected ErrInvalidFileType for signature mismatch on image/jpeg, got: %v", err)
		}
	})

	// ─── 3. HTTP handleUploadFile Validation ──────────────────────────────────
	t.Run("HTTP Upload Malformed Conversation ID", func(t *testing.T) {
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		_ = writer.WriteField("conversation_id", "not-a-valid-uuid")

		part, err := writer.CreateFormFile("file", "test.txt")
		if err != nil {
			t.Fatalf("failed to create form file: %v", err)
		}
		_, _ = part.Write([]byte("hello world text file content"))
		_ = writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/api/v1/files", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())

		caller := &auth.User{ID: alice, Username: "alice"}
		req = req.WithContext(middleware.ContextWithUser(req.Context(), caller))

		rec := httptest.NewRecorder()
		handler := handleUploadFile(filesSvc, 10*1024*1024)
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request for malformed conversation_id, got %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("HTTP Upload Unauthorized Conversation ID", func(t *testing.T) {
		unauthorizedConvID := uuid.New()
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		_ = writer.WriteField("conversation_id", unauthorizedConvID.String())

		part, err := writer.CreateFormFile("file", "test.txt")
		if err != nil {
			t.Fatalf("failed to create form file: %v", err)
		}
		_, _ = part.Write([]byte("hello world text file content"))
		_ = writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/api/v1/files", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())

		caller := &auth.User{ID: alice, Username: "alice"}
		req = req.WithContext(middleware.ContextWithUser(req.Context(), caller))

		rec := httptest.NewRecorder()
		handler := handleUploadFile(filesSvc, 10*1024*1024)
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden when uploading to unauthorized conversation, got %d: %s", rec.Code, rec.Body.String())
		}
	})
}
