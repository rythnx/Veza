package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/crypto"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
	"github.com/rythnx/Veza/backend/internal/middleware"
)

func TestAuditRemediation_MessagingAndCryptoInvariants(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)
	cryptoSvc := crypto.NewService(database)
	store := gdrive.NewMockStorageProvider(true)
	folderMgr := gdrive.NewFolderManager(database, store, "Veza-Cloud", "")
	filesSvc := files.NewService(database, store, folderMgr, 50*1024*1024)

	nano := time.Now().UnixNano()
	createUser := func(tag string) *auth.User {
		uid := uuid.New()
		uname := fmt.Sprintf("ar_%s_%d", tag, nano)
		email := uname + "@veza.test"
		if _, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
			VALUES ($1, $2, $3, 'hash', $4, TRUE)
		`, uid, uname, email, uname); err != nil {
			t.Fatalf("create user %s: %v", tag, err)
		}
		return &auth.User{ID: uid, Username: uname, Email: email}
	}

	alice := createUser("alice")
	bob := createUser("bob")
	charlie := createUser("charlie")

	// 1. Prekey GET access control rejects blocked caller via both service and HTTP handler.
	signPub, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	idPub := make([]byte, 32)
	spkPub := make([]byte, 32)
	_, _ = rand.Read(idPub)
	_, _ = rand.Read(spkPub)
	if err := cryptoSvc.UploadPrekeys(ctx, alice.ID, crypto.UploadPrekeysInput{
		IdentityPublicKey:  base64.StdEncoding.EncodeToString(idPub),
		IdentitySigningKey: base64.StdEncoding.EncodeToString(signPub),
		SignedPrekeyPublic: base64.StdEncoding.EncodeToString(spkPub),
		SignedPrekeySig:    base64.StdEncoding.EncodeToString(ed25519.Sign(signPriv, spkPub)),
	}); err != nil {
		t.Fatalf("UploadPrekeys: %v", err)
	}

	if _, err := database.ExecContext(ctx, `
		INSERT INTO blocked_users (blocker_id, blocked_id) VALUES ($1, $2)
	`, alice.ID, charlie.ID); err != nil {
		t.Fatalf("insert block: %v", err)
	}

	if _, err := cryptoSvc.GetPrekeyBundleForCaller(ctx, charlie.ID, alice.ID, false); !errors.Is(err, crypto.ErrPrekeyAccessDenied) {
		t.Fatalf("expected ErrPrekeyAccessDenied for blocked caller, got %v", err)
	}

	r := chi.NewRouter()
	r.Get("/api/v1/crypto/prekeys/{userID}", handleGetPrekeyBundle(cryptoSvc))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/crypto/prekeys/"+alice.ID.String(), nil)
	req = req.WithContext(middleware.ContextWithUser(req.Context(), charlie))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for blocked caller prekey GET, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. RemoveReaction enforces conversation isolation.
	convAB, err := msgSvc.GetOrCreateConversation(ctx, alice.ID, bob.ID)
	if err != nil {
		t.Fatalf("GetOrCreateConversation AB: %v", err)
	}
	convBC, err := msgSvc.GetOrCreateConversation(ctx, bob.ID, charlie.ID)
	if err != nil {
		t.Fatalf("GetOrCreateConversation BC: %v", err)
	}

	ephKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nonce := base64.StdEncoding.EncodeToString(make([]byte, 24))
	msg, err := msgSvc.SendMessage(ctx, alice.ID, convAB.ID, messaging.SendMessageInput{
		IsEncrypted:  true,
		Ciphertext:   "Y2lwaGVydGV4dA==",
		EphemeralKey: ephKey,
		Nonce:        nonce,
	})
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if err := msgSvc.AddReaction(ctx, bob.ID, convAB.ID, msg.ID, "❤️"); err != nil {
		t.Fatalf("AddReaction: %v", err)
	}
	// Bob belongs to convBC, but msg belongs to convAB — wrong convID must NOT remove the reaction in convAB!
	if err := msgSvc.RemoveReaction(ctx, bob.ID, convBC.ID, msg.ID, "❤️"); err != nil {
		t.Fatalf("unexpected error on mismatched-conv RemoveReaction: %v", err)
	}
	var reactCount int
	if err := database.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM message_reactions WHERE message_id = $1 AND user_id = $2
	`, msg.ID, bob.ID).Scan(&reactCount); err != nil {
		t.Fatalf("count reactions after wrong-conv remove: %v", err)
	}
	if reactCount != 1 {
		t.Fatalf("expected reaction in convAB to remain intact after convBC RemoveReaction, got count=%d", reactCount)
	}
	if err := msgSvc.RemoveReaction(ctx, bob.ID, convAB.ID, msg.ID, "❤️"); err != nil {
		t.Fatalf("expected RemoveReaction in owning conv to succeed, got %v", err)
	}
	if err := database.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM message_reactions WHERE message_id = $1 AND user_id = $2
	`, msg.ID, bob.ID).Scan(&reactCount); err != nil {
		t.Fatalf("count reactions after owning-conv remove: %v", err)
	}
	if reactCount != 0 {
		t.Fatalf("expected reaction removed after convAB RemoveReaction, got count=%d", reactCount)
	}

	// 3. Group SetDisappearingDuration requires admin/owner, and owner cannot self-demote.
	group, err := msgSvc.CreateGroupConversationWithDetails(ctx, alice.ID, "Regression Group", "", nil, false, []uuid.UUID{bob.ID})
	if err != nil {
		t.Fatalf("CreateGroupConversationWithDetails: %v", err)
	}
	if err := msgSvc.SetDisappearingDuration(ctx, bob.ID, group.ID, 60); !errors.Is(err, messaging.ErrUnauthorizedAction) {
		t.Fatalf("expected ErrUnauthorizedAction for non-admin member SetDisappearingDuration, got %v", err)
	}
	if err := msgSvc.SetDisappearingDuration(ctx, alice.ID, group.ID, 60); err != nil {
		t.Fatalf("expected owner SetDisappearingDuration to succeed, got %v", err)
	}
	if err := msgSvc.UpdateParticipantRole(ctx, group.ID, alice.ID, alice.ID, "admin"); !errors.Is(err, messaging.ErrUnauthorizedAction) {
		t.Fatalf("expected ErrUnauthorizedAction on owner self-demotion, got %v", err)
	}

	// 4. CreateFolder & UpdateFolder reject conversations the user is not part of.
	if _, err := msgSvc.CreateFolder(ctx, alice.ID, "StolenFolder", "folder", []uuid.UUID{convBC.ID}); !errors.Is(err, messaging.ErrNotParticipant) {
		t.Fatalf("expected ErrNotParticipant on CreateFolder with foreign conv, got %v", err)
	}
	validFolder, err := msgSvc.CreateFolder(ctx, alice.ID, "ValidFolder", "folder", []uuid.UUID{convAB.ID})
	if err != nil {
		t.Fatalf("CreateFolder valid: %v", err)
	}
	if _, err := msgSvc.UpdateFolder(ctx, alice.ID, validFolder.ID, "Renamed", "folder", []uuid.UUID{convBC.ID}); !errors.Is(err, messaging.ErrNotParticipant) {
		t.Fatalf("expected ErrNotParticipant on UpdateFolder with foreign conv, got %v", err)
	}

	// 5. SendMessage rejects chat-archives and active avatar files as attachments.
	archivePayload := []byte(`{"messages":[]}`)
	archiveRec, err := filesSvc.UploadStream(ctx, alice.ID, nil, "export.json", bytes.NewReader(archivePayload), int64(len(archivePayload)), "application/json", false, gdrive.CategoryChatArchives)
	if err != nil {
		t.Fatalf("UploadStream archive: %v", err)
	}
	if _, err := msgSvc.SendMessage(ctx, alice.ID, convAB.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        "Y2lwaGVydGV4dA==",
		EphemeralKey:      ephKey,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{archiveRec.ID},
	}); !errors.Is(err, messaging.ErrAttachmentUnavailable) {
		t.Fatalf("expected ErrAttachmentUnavailable when attaching chat archive, got %v", err)
	}

	pngPayload := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0x0d, 'I', 'H', 'D', 'R', 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0}
	avatarRec, err := filesSvc.UploadStream(ctx, alice.ID, nil, "avatar.png", bytes.NewReader(pngPayload), int64(len(pngPayload)), "image/png", false, gdrive.CategoryProfile)
	if err != nil {
		t.Fatalf("UploadStream avatar: %v", err)
	}
	if _, err := database.ExecContext(ctx, `UPDATE users SET avatar_file_id = $1 WHERE id = $2`, avatarRec.ID, alice.ID); err != nil {
		t.Fatalf("assign avatar_file_id: %v", err)
	}
	if _, err := msgSvc.SendMessage(ctx, alice.ID, convAB.ID, messaging.SendMessageInput{
		IsEncrypted:       true,
		Ciphertext:        "Y2lwaGVydGV4dA==",
		EphemeralKey:      ephKey,
		Nonce:             nonce,
		AttachmentFileIDs: []uuid.UUID{avatarRec.ID},
	}); !errors.Is(err, messaging.ErrAttachmentUnavailable) {
		t.Fatalf("expected ErrAttachmentUnavailable when attaching active avatar, got %v", err)
	}
}
