package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/crypto"
	"github.com/rythnx/Veza/backend/internal/middleware"
)

func TestPhase2B_GetPrekeyBundleNeverConsumesOTPKAndPostClaimEnforcesBlocks(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	cryptoSvc := crypto.NewService(database)

	nano := time.Now().UnixNano()
	createUser := func(tag string) *auth.User {
		uid := uuid.New()
		uname := fmt.Sprintf("pk_%s_%d", tag, nano)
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
	blockedCaller := createUser("blocked")

	if _, err := database.ExecContext(ctx, `
		INSERT INTO blocked_users (blocker_id, blocked_id) VALUES ($1, $2)
	`, alice.ID, blockedCaller.ID); err != nil {
		t.Fatalf("block user: %v", err)
	}

	signPub, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	idPub := make([]byte, 32)
	spkPub := make([]byte, 32)
	_, _ = rand.Read(idPub)
	_, _ = rand.Read(spkPub)
	sig := ed25519.Sign(signPriv, spkPub)

	var otpks []string
	for i := 0; i < 2; i++ {
		k := make([]byte, 32)
		_, _ = rand.Read(k)
		otpks = append(otpks, base64.StdEncoding.EncodeToString(k))
	}

	if err := cryptoSvc.UploadPrekeys(ctx, alice.ID, crypto.UploadPrekeysInput{
		IdentityPublicKey:  base64.StdEncoding.EncodeToString(idPub),
		IdentitySigningKey: base64.StdEncoding.EncodeToString(signPub),
		SignedPrekeyPublic: base64.StdEncoding.EncodeToString(spkPub),
		SignedPrekeySig:    base64.StdEncoding.EncodeToString(sig),
		OneTimePrekeys:     otpks,
	}); err != nil {
		t.Fatalf("UploadPrekeys: %v", err)
	}

	r := chi.NewRouter()
	r.Get("/api/v1/crypto/prekeys/{userID}", handleGetPrekeyBundle(cryptoSvc))
	r.Post("/api/v1/crypto/prekeys/{userID}/claim", handleClaimPrekeyBundle(cryptoSvc))

	// 1. Repeated GET requests (including malicious ?consume=true) MUST NOT exhaust OTPKs.
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/crypto/prekeys/"+alice.ID.String()+"?consume=true", nil)
		req = req.WithContext(middleware.ContextWithUser(req.Context(), bob))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET prekey bundle failed: %d (%s)", rec.Code, rec.Body.String())
		}
		var b crypto.PrekeyBundle
		if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
			t.Fatalf("decode bundle: %v", err)
		}
		if b.OneTimePrekey != nil {
			t.Fatalf("safe GET unexpectedly returned/consumed an OTPK: %+v", b.OneTimePrekey)
		}
	}

	// Verify all 2 OTPKs remain intact in DB.
	var remaining int
	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM one_time_prekeys WHERE user_id = $1 AND consumed_at IS NULL`, alice.ID).Scan(&remaining)
	if remaining != 2 {
		t.Fatalf("expected 2 remaining OTPKs after GET floods, got %d", remaining)
	}

	// 2. Blocked caller attempting POST /claim must be rejected with 403 Forbidden.
	blockedReq := httptest.NewRequest(http.MethodPost, "/api/v1/crypto/prekeys/"+alice.ID.String()+"/claim", nil)
	blockedReq = blockedReq.WithContext(middleware.ContextWithUser(blockedReq.Context(), blockedCaller))
	blockedRec := httptest.NewRecorder()
	r.ServeHTTP(blockedRec, blockedReq)
	if blockedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked caller on POST claim, got %d (%s)", blockedRec.Code, blockedRec.Body.String())
	}

	// 3. Explicit POST /claim by non-blocked user consumes exactly 1 OTPK cleanly.
	claimReq := httptest.NewRequest(http.MethodPost, "/api/v1/crypto/prekeys/"+alice.ID.String()+"/claim", nil)
	claimReq = claimReq.WithContext(middleware.ContextWithUser(claimReq.Context(), bob))
	claimRec := httptest.NewRecorder()
	r.ServeHTTP(claimRec, claimReq)
	if claimRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST claim, got %d (%s)", claimRec.Code, claimRec.Body.String())
	}
	var claimed crypto.PrekeyBundle
	if err := json.Unmarshal(claimRec.Body.Bytes(), &claimed); err != nil {
		t.Fatalf("decode claimed bundle: %v", err)
	}
	if claimed.OneTimePrekey == nil || *claimed.OneTimePrekey == "" {
		t.Fatalf("expected non-empty OTPK on explicit POST claim")
	}

	_ = database.QueryRowContext(ctx, `SELECT COUNT(*) FROM one_time_prekeys WHERE user_id = $1 AND consumed_at IS NULL`, alice.ID).Scan(&remaining)
	if remaining != 1 {
		t.Fatalf("expected 1 remaining OTPK after single POST claim, got %d", remaining)
	}
}
