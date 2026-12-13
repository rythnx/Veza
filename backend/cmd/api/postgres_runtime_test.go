package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/crypto"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/messaging"
	"github.com/rythnx/Veza/backend/internal/users"
)

func getRuntimePostgresURL() string {
	if url := os.Getenv("DATABASE_URL"); url != "" {
		return url
	}
	if _, err := os.Stat("/tmp/.s.PGSQL.5432"); err == nil {
		return "postgres://veza@/veza?host=/tmp&sslmode=disable"
	}
	return "postgres://veza@/veza?host=/tmp/pg_socket&sslmode=disable"
}

func getDatabaseURLForDB(baseStr, targetDB string) string {
	u, err := url.Parse(baseStr)
	if err != nil {
		if _, statErr := os.Stat("/tmp/.s.PGSQL.5432"); statErr == nil {
			return fmt.Sprintf("postgres://veza@/%s?host=/tmp&sslmode=disable", targetDB)
		}
		return fmt.Sprintf("postgres://veza@/%s?host=/tmp/pg_socket&sslmode=disable", targetDB)
	}
	u.Path = "/" + targetDB
	return u.String()
}

func ensureMigrations(database *db.DB) error {
	_, err := database.RunMigrationsLocked(context.Background(), "../../migrations", true)
	return err
}

func getRuntimeDB(t *testing.T) *db.DB {
	t.Helper()
	url := getRuntimePostgresURL()
	database, err := db.Connect(url)
	if err != nil {
		t.Skipf("Skipping runtime PostgreSQL test: unable to connect to %s: %v", url, err)
	}
	if err := ensureMigrations(database); err != nil {
		t.Fatalf("Failed to apply initial migrations: %v", err)
	}
	return database
}

// ─── 1. Clean Database Migrations ─────────────────────────────────────────────

func TestPostgreSQLCleanMigrations(t *testing.T) {
	adminDB := getRuntimeDB(t)
	defer adminDB.Close()

	testDBName := fmt.Sprintf("veza_migration_test_%d", time.Now().UnixNano())
	_, err := adminDB.Exec(fmt.Sprintf("CREATE DATABASE %s OWNER veza", testDBName))
	if err != nil {
		t.Fatalf("Failed to create isolated migration database: %v", err)
	}
	defer func() {
		_, _ = adminDB.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %s", testDBName))
	}()

	migrationURL := getDatabaseURLForDB(getRuntimePostgresURL(), testDBName)
	migDB, err := db.Connect(migrationURL)
	if err != nil {
		t.Fatalf("Failed to open connection to %s: %v", testDBName, err)
	}
	defer migDB.Close()

	migStatus, err := migDB.RunMigrationsLocked(context.Background(), "../../migrations", true)
	if err != nil {
		t.Fatalf("Failed to run migrations on fresh database: %v", err)
	}
	if !migStatus.IsHealthy || migStatus.AppliedCount != 19 || migStatus.TotalCount != 19 {
		t.Fatalf("Unexpected migration status on fresh DB: %+v", migStatus)
	}

	expectedTables := []string{
		"users",
		"user_settings",
		"blocked_users",
		"conversations",
		"conversation_participants",
		"messages",
		"message_revisions",
		"message_reactions",
		"pinned_messages",
		"deleted_messages_for_user",
		"user_conversation_states",
		"user_chat_folders",
		"chat_folder_conversations",
		"files",
		"message_attachments",
		"sessions",
		"email_verifications",
		"user_keys",
		"one_time_prekeys",
		"user_key_vaults",
		"email_outbox",
		"user_storage_mappings",
		"storage_system_folders",
		"schema_migrations",
		"login_attempts",
		"storage_cleanup_jobs",
		"hidden_recommendations",
		"user_reports",
		"account_deletion_jobs",
		"account_deletion_audit",
	}

	for _, tbl := range expectedTables {
		var exists bool
		err := migDB.QueryRow(`
			SELECT EXISTS (
				SELECT 1 FROM information_schema.tables 
				WHERE table_schema = 'public' AND table_name = $1
			)
		`, tbl).Scan(&exists)
		if err != nil {
			t.Fatalf("Failed to check existence of table %s: %v", tbl, err)
		}
		if !exists {
			t.Errorf("Migration verification failure: table %q does not exist", tbl)
		}
	}

	expectedColumns := []struct{ table, column string }{
		{"files", "status"},
		{"users", "account_status"},
		{"email_outbox", "updated_at"},
	}
	for _, col := range expectedColumns {
		var exists bool
		err := migDB.QueryRow(`
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2
			)
		`, col.table, col.column).Scan(&exists)
		if err != nil {
			t.Fatalf("Failed to check column %s.%s: %v", col.table, col.column, err)
		}
		if !exists {
			t.Errorf("Migration verification failure: column %s.%s does not exist", col.table, col.column)
		}
	}
}

// ─── 2. Forgot-Password Concurrency & Cooldown ────────────────────────────────

func TestPostgreSQLForgotPasswordConcurrencyAndCooldown(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	authSvc := auth.NewService(database, 10, 5)

	testEmail := fmt.Sprintf("concur_%d@veza.test", time.Now().UnixNano())
	userID := uuid.New()

	// Insert test user
	_, err := database.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, display_name)
		VALUES ($1, $2, $3, 'hash123', 'Concurrent Tester')
	`, userID, fmt.Sprintf("user_%d", time.Now().UnixNano()), testEmail)
	if err != nil {
		t.Fatalf("Failed to insert test user: %v", err)
	}

	// 1. Concurrent ForgotPassword requests: 10 goroutines simulate flood attack
	const workers = 10
	var wg sync.WaitGroup
	var successCount atomic.Int32
	var cooldownCount atomic.Int32
	var errorCount atomic.Int32

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, otp, err := authSvc.ForgotPassword(ctx, testEmail)
			if err == nil && otp != "" {
				successCount.Add(1)
			} else if err == auth.ErrResendCooldown {
				cooldownCount.Add(1)
			} else {
				errorCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if successCount.Load() != 1 {
		t.Fatalf("Concurrency failure: expected exactly 1 successful OTP generation, got %d (cooldown count: %d, errors: %d)",
			successCount.Load(), cooldownCount.Load(), errorCount.Load())
	}
	if cooldownCount.Load() != workers-1 {
		t.Errorf("Cooldown failure: expected %d requests blocked by cooldown, got %d", workers-1, cooldownCount.Load())
	}

	// 2. OTP Invalidation: verify previous OTP marked used when subsequent allowed request is processed
	// Simulate time passing (advance created_at past 60s cooldown)
	_, err = database.ExecContext(ctx, `
		UPDATE email_verifications 
		SET created_at = now() - INTERVAL '65 seconds'
		WHERE user_id = $1 AND purpose = 'password_reset'
	`, userID)
	if err != nil {
		t.Fatalf("Failed to simulate cooldown expiration: %v", err)
	}

	// Second request succeeds
	_, otp2, err := authSvc.ForgotPassword(ctx, testEmail)
	if err != nil {
		t.Fatalf("Second forgot password after cooldown failed: %v", err)
	}
	if otp2 == "" {
		t.Fatalf("Second forgot password returned empty OTP")
	}

	// Verify the original OTP is marked used_at IS NOT NULL
	var invalidatedCount int
	err = database.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM email_verifications
		WHERE user_id = $1 AND purpose = 'password_reset' AND used_at IS NOT NULL
	`, userID).Scan(&invalidatedCount)
	if err != nil {
		t.Fatalf("Failed to query invalidated OTP count: %v", err)
	}
	if invalidatedCount != 1 {
		t.Errorf("Invalidation failure: expected 1 invalidated OTP, got %d", invalidatedCount)
	}
}

// ─── 3. Privacy Settings Across Multiple Users ────────────────────────────────

func TestPostgreSQLPrivacySettingsAcrossMultipleUsers(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	usersSvc := users.NewService(database)

	userA := uuid.New()
	userB := uuid.New()
	userC := uuid.New()

	ts := time.Now().UnixNano()
	for _, u := range []struct {
		id   uuid.UUID
		name string
	}{
		{userA, fmt.Sprintf("alice_%d", ts)},
		{userB, fmt.Sprintf("bob_%d", ts)},
		{userC, fmt.Sprintf("carol_%d", ts)},
	} {
		_, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, tagline, is_verified)
			VALUES ($1, $2, $3, 'hash123', $4, 'Super Secret Bio', TRUE)
		`, u.id, u.name, u.name+"@veza.test", strings.ToUpper(u.name))
		if err != nil {
			t.Fatalf("Failed to insert user %s: %v", u.name, err)
		}
	}

	// User A sets bio_visibility = 'contacts', profile_photo_visibility = 'nobody'
	_, err := database.ExecContext(ctx, `
		INSERT INTO user_settings (user_id, bio_visibility, profile_photo_visibility)
		VALUES ($1, 'contacts', 'nobody')
	`, userA)
	if err != nil {
		t.Fatalf("Failed to insert user_settings: %v", err)
	}

	// User B (not in contacts) queries User A
	pB, err := usersSvc.GetProfile(ctx, userB, userA)
	if err != nil {
		t.Fatalf("User B GetProfile failed: %v", err)
	}
	if pB.Tagline != "" {
		t.Errorf("Privacy leak: User B saw tagline %q (expected empty)", pB.Tagline)
	}

	// User C has an active conversation with User A (in contacts)
	_, err = database.ExecContext(ctx, `
		INSERT INTO conversations (id, participant_a, participant_b)
		VALUES ($1, $2, $3)
	`, uuid.New(), userA, userC)
	if err != nil {
		t.Fatalf("Failed to create conversation: %v", err)
	}

	pC, err := usersSvc.GetProfile(ctx, userC, userA)
	if err != nil {
		t.Fatalf("User C GetProfile failed: %v", err)
	}
	if pC.Tagline != "Super Secret Bio" {
		t.Errorf("Privacy failure: Contact User C should see bio, got %q", pC.Tagline)
	}

	// User A self-view: always sees everything
	pA, err := usersSvc.GetProfile(ctx, userA, userA)
	if err != nil {
		t.Fatalf("User A self GetProfile failed: %v", err)
	}
	if pA.Tagline != "Super Secret Bio" {
		t.Errorf("Self view failure: User A should see bio, got %q", pA.Tagline)
	}
}

// ─── 4. Blocked-User Conversation & Message History Access ─────────────────────

func TestPostgreSQLBlockedUserConversationAndMessageHistory(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)
	usersSvc := users.NewService(database)

	userX := uuid.New()
	userY := uuid.New()

	ts := time.Now().UnixNano()
	for _, u := range []struct {
		id   uuid.UUID
		name string
	}{
		{userX, fmt.Sprintf("blocker_x_%d", ts)},
		{userY, fmt.Sprintf("blocked_y_%d", ts)},
	} {
		_, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, tagline, is_verified)
			VALUES ($1, $2, $3, 'hash123', $4, 'Bio Info', TRUE)
		`, u.id, u.name, u.name+"@veza.test", u.name)
		if err != nil {
			t.Fatalf("Failed to insert user %s: %v", u.name, err)
		}
	}

	convID := uuid.New()
	_, err := database.ExecContext(ctx, `
		INSERT INTO conversations (id, participant_a, participant_b)
		VALUES ($1, $2, $3)
	`, convID, userX, userY)
	if err != nil {
		t.Fatalf("Failed to create conversation: %v", err)
	}

	// Insert message before block
	_, err = database.ExecContext(ctx, `
		INSERT INTO messages (id, conversation_id, sender_id, recipient_id, ciphertext, is_encrypted)
		VALUES ($1, $2, $3, $4, 'cGVlay1hLWJvbw==', true)
	`, uuid.New(), convID, userX, userY)
	if err != nil {
		t.Fatalf("Failed to insert message: %v", err)
	}

	// User X blocks User Y
	_, err = database.ExecContext(ctx, `
		INSERT INTO blocked_users (blocker_id, blocked_id)
		VALUES ($1, $2)
	`, userX, userY)
	if err != nil {
		t.Fatalf("Failed to block user: %v", err)
	}

	// 1. Blocked user Y calls GetMessages: must be rejected with ErrUserBlocked
	_, err = msgSvc.GetMessages(ctx, userY, convID, 50, nil, nil)
	if err != messaging.ErrUserBlocked {
		t.Errorf("Expected ErrUserBlocked for blocked user GetMessages, got %v", err)
	}

	// 2. Blocked user Y calls SendMessage: must be rejected with ErrUserBlocked
	ephemB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nonceB64 := base64.StdEncoding.EncodeToString(make([]byte, 24))
	_, err = msgSvc.SendMessage(ctx, userY, convID, messaging.SendMessageInput{
		IsEncrypted:  true,
		Ciphertext:   "AAAA",
		EphemeralKey: ephemB64,
		Nonce:        nonceB64,
	})
	if err != messaging.ErrUserBlocked {
		t.Errorf("Expected ErrUserBlocked for blocked user SendMessage, got %v", err)
	}

	// 3. Blocked user Y calls GetProfile on User X: tagline must be masked
	p, err := usersSvc.GetProfile(ctx, userY, userX)
	if err != nil {
		t.Fatalf("GetProfile failed: %v", err)
	}
	if p.Tagline != "" {
		t.Errorf("Expected masked tagline for blocked relationship, got %q", p.Tagline)
	}
}

// ─── 5. Session Expiration & Revocation ────────────────────────────────────────

func TestPostgreSQLSessionExpirationAndRevocation(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	authSvc := auth.NewService(database, 10, 5)

	testUser := uuid.New()
	_, err := database.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, display_name)
		VALUES ($1, $2, $3, 'hash123', 'Session Tester')
	`, testUser, fmt.Sprintf("session_user_%d", time.Now().UnixNano()), fmt.Sprintf("session_%d@veza.test", time.Now().UnixNano()))
	if err != nil {
		t.Fatalf("Failed to insert test user: %v", err)
	}

	// Create 2 sessions
	sess1, err := authSvc.CreateSession(ctx, testUser)
	if err != nil {
		t.Fatalf("CreateSession 1 failed: %v", err)
	}
	sess2, err := authSvc.CreateSession(ctx, testUser)
	if err != nil {
		t.Fatalf("CreateSession 2 failed: %v", err)
	}

	// Verify both sessions valid
	u1, err := authSvc.GetSession(ctx, sess1.Token)
	if err != nil || u1.ID != testUser {
		t.Fatalf("GetSession 1 failed: %v", err)
	}
	u2, err := authSvc.GetSession(ctx, sess2.Token)
	if err != nil || u2.ID != testUser {
		t.Fatalf("GetSession 2 failed: %v", err)
	}

	// Revoke Session 1 by ID
	if err := authSvc.RevokeSessionByID(ctx, testUser, sess1.ID); err != nil {
		t.Fatalf("RevokeSessionByID failed: %v", err)
	}

	// Session 1 is now invalid
	_, err = authSvc.GetSession(ctx, sess1.Token)
	if err != auth.ErrSessionNotFound {
		t.Errorf("Expected ErrSessionNotFound for revoked token1, got %v", err)
	}

	// Session 2 is still valid
	_, err = authSvc.GetSession(ctx, sess2.Token)
	if err != nil {
		t.Errorf("Session 2 should still be valid, got %v", err)
	}

	// RevokeAllUserSessions revokes remaining sessions
	if err := authSvc.RevokeAllUserSessions(ctx, testUser); err != nil {
		t.Fatalf("RevokeAllUserSessions failed: %v", err)
	}

	// Session 2 is now also invalid
	_, err = authSvc.GetSession(ctx, sess2.Token)
	if err != auth.ErrSessionNotFound {
		t.Errorf("Expected ErrSessionNotFound for token2 after RevokeAll, got %v", err)
	}

	// ListSessions returns 0 active sessions
	sessions, err := authSvc.ListSessions(ctx, testUser, sess2.Token)
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(sessions) != 0 {
		t.Errorf("Expected 0 active sessions, got %d", len(sessions))
	}

	// 3. Test actual timestamp expiration (expires_at in past)
	sessExpired, err := authSvc.CreateSession(ctx, testUser)
	if err != nil {
		t.Fatalf("CreateSession for expiration test failed: %v", err)
	}
	_, err = database.ExecContext(ctx, `
		UPDATE sessions SET expires_at = now() - INTERVAL '10 seconds' WHERE id = $1
	`, sessExpired.ID)
	if err != nil {
		t.Fatalf("Failed to simulate session expiration: %v", err)
	}
	// Give cache moment and verify GetSession rejects expired session
	_, err = authSvc.GetSession(ctx, sessExpired.Token)
	if err != auth.ErrSessionNotFound {
		t.Errorf("Expected ErrSessionNotFound for expired session timestamp, got %v", err)
	}

	_ = sess2
}

// ─── 6. Prekey Consumption & Concurrent Requests ──────────────────────────────

func TestPostgreSQLPrekeyConsumptionAndConcurrency(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	cryptoSvc := crypto.NewService(database)

	targetUser := uuid.New()
	_, err := database.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
		VALUES ($1, $2, $3, 'hash123', 'Prekey Target', TRUE)
	`, targetUser, fmt.Sprintf("prekey_user_%d", time.Now().UnixNano()), fmt.Sprintf("prekey_%d@veza.test", time.Now().UnixNano()))
	if err != nil {
		t.Fatalf("Failed to insert test user: %v", err)
	}

	// Generate authentic Ed25519 signing key and signed prekey
	signPub, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	spkPub := make([]byte, 32)
	if _, err := rand.Read(spkPub); err != nil {
		t.Fatalf("rand.Read spkPub failed: %v", err)
	}
	sig := ed25519.Sign(signPriv, spkPub)

	idPub := make([]byte, 32)
	if _, err := rand.Read(idPub); err != nil {
		t.Fatalf("rand.Read idPub failed: %v", err)
	}

	// Upload prekeys with 10 OTPKs (each 32 bytes)
	otpkList := make([]string, 10)
	for i := 0; i < 10; i++ {
		otpkBytes := make([]byte, 32)
		if _, err := rand.Read(otpkBytes); err != nil {
			t.Fatalf("rand.Read otpk failed: %v", err)
		}
		otpkList[i] = base64.StdEncoding.EncodeToString(otpkBytes)
	}

	err = cryptoSvc.UploadPrekeys(ctx, targetUser, crypto.UploadPrekeysInput{
		IdentityPublicKey:  base64.StdEncoding.EncodeToString(idPub),
		IdentitySigningKey: base64.StdEncoding.EncodeToString(signPub),
		SignedPrekeyPublic: base64.StdEncoding.EncodeToString(spkPub),
		SignedPrekeySig:    base64.StdEncoding.EncodeToString(sig),
		OneTimePrekeys:     otpkList,
	})
	if err != nil {
		t.Fatalf("UploadPrekeys failed: %v", err)
	}

	// Fire 10 concurrent requests to fetch prekey bundles
	const fetchers = 10
	var wg sync.WaitGroup
	consumedKeys := make([]string, fetchers)
	var errorsList []error
	var mu sync.Mutex

	for i := 0; i < fetchers; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			bundle, err := cryptoSvc.GetPrekeyBundle(ctx, targetUser)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errorsList = append(errorsList, err)
			} else if bundle.OneTimePrekey != nil {
				consumedKeys[idx] = *bundle.OneTimePrekey
			}
		}()
	}
	wg.Wait()

	if len(errorsList) > 0 {
		t.Fatalf("Concurrent GetPrekeyBundle encountered errors: %v", errorsList)
	}

	// Verify all 10 fetched OTPKs are completely unique (no race condition double-consumption)
	keySet := make(map[string]bool)
	for _, k := range consumedKeys {
		if k == "" {
			t.Errorf("Expected OTPK in bundle, but got nil")
		}
		if keySet[k] {
			t.Errorf("Duplicate OTPK consumed: %s", k)
		}
		keySet[k] = true
	}

	if len(keySet) != 10 {
		t.Fatalf("Expected exactly 10 unique consumed OTPKs, got %d", len(keySet))
	}

	// 11th request: all OTPKs exhausted, bundle returned with nil OTPK (graceful fallback)
	bundle11, err := cryptoSvc.GetPrekeyBundle(ctx, targetUser)
	if err != nil {
		t.Fatalf("11th GetPrekeyBundle failed: %v", err)
	}
	if bundle11.OneTimePrekey != nil {
		t.Errorf("Expected nil OTPK after exhaustion, got %s", *bundle11.OneTimePrekey)
	}
}

// ─── 7. Adversarial Test: Vault Rejects Unauthorized Identity Key Replacement ──

func TestPostgreSQLVaultRejectsUnauthorizedIdentitySubstitution(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	cryptoSvc := crypto.NewService(database)

	victimUser := uuid.New()
	_, err := database.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, display_name, is_verified)
		VALUES ($1, $2, $3, 'real_secret_password_hash', 'Victim User', TRUE)
	`, victimUser, fmt.Sprintf("victim_%d", time.Now().UnixNano()), fmt.Sprintf("victim_%d@veza.test", time.Now().UnixNano()))
	if err != nil {
		t.Fatalf("Failed to insert victim user: %v", err)
	}

	// 1. Victim uploads genuine keys
	signPub1, signPriv1, _ := ed25519.GenerateKey(rand.Reader)
	spkPub1 := make([]byte, 32)
	rand.Read(spkPub1)
	sig1 := ed25519.Sign(signPriv1, spkPub1)
	idPub1 := make([]byte, 32)
	rand.Read(idPub1)

	otpkBytes1 := make([]byte, 32)
	rand.Read(otpkBytes1)

	err = cryptoSvc.UploadPrekeys(ctx, victimUser, crypto.UploadPrekeysInput{
		IdentityPublicKey:  base64.StdEncoding.EncodeToString(idPub1),
		IdentitySigningKey: base64.StdEncoding.EncodeToString(signPub1),
		SignedPrekeyPublic: base64.StdEncoding.EncodeToString(spkPub1),
		SignedPrekeySig:    base64.StdEncoding.EncodeToString(sig1),
		OneTimePrekeys:     []string{base64.StdEncoding.EncodeToString(otpkBytes1)},
	})
	if err != nil {
		t.Fatalf("UploadPrekeys failed: %v", err)
	}

	// 2. Attacker possesses session token and attempts to call SaveKeyVault with hostile replacement keys
	signPub2, signPriv2, _ := ed25519.GenerateKey(rand.Reader)
	spkPub2 := make([]byte, 32)
	rand.Read(spkPub2)
	sig2 := ed25519.Sign(signPriv2, spkPub2)
	idPub2 := make([]byte, 32)
	rand.Read(idPub2)

	err = cryptoSvc.SaveKeyVault(ctx, victimUser, crypto.SaveVaultInput{
		VaultCiphertext:    "hostile_ciphertext",
		VaultNonce:         "hostile_nonce",
		VaultSalt:          "hostile_salt",
		VaultVersion:       2,
		IdentityPublicKey:  base64.StdEncoding.EncodeToString(idPub2),
		IdentitySigningKey: base64.StdEncoding.EncodeToString(signPub2),
		SignedPrekeyPublic: base64.StdEncoding.EncodeToString(spkPub2),
		SignedPrekeySig:    base64.StdEncoding.EncodeToString(sig2),
	})

	// 3. Must be strictly rejected!
	if err == nil {
		t.Fatalf("Vulnerability: SaveKeyVault should have rejected unauthorized identity key substitution")
	}
	if !strings.Contains(err.Error(), "identity replacement requires password authentication") {
		t.Errorf("Expected password authentication error, got: %v", err)
	}

	// 4. Verify victim's original public key remains intact!
	bundleAfter, err := cryptoSvc.GetPrekeyBundle(ctx, victimUser)
	if err != nil {
		t.Fatalf("GetPrekeyBundle failed: %v", err)
	}
	expectedOriginalKey := base64.StdEncoding.EncodeToString(idPub1)
	if bundleAfter.IdentityPublicKey != expectedOriginalKey {
		t.Errorf("Integrity failure: expected original key %s, got %s", expectedOriginalKey, bundleAfter.IdentityPublicKey)
	}
}

// ─── 8. Real Integration Verification: Full Lifecycle & Group Operations ─────

func TestPostgreSQLFullLiveLifecycleAndGroupOperations(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()

	ctx := context.Background()
	authSvc := auth.NewService(database, 10, 5)
	hub := messaging.NewHub()
	msgSvc := messaging.NewService(database, hub)
	filesSvc := files.NewService(database, nil, nil, 100*1024*1024)

	nano := time.Now().UnixNano()
	aliceEmail := fmt.Sprintf("alice_live_%d@veza.test", nano)
	bobEmail := fmt.Sprintf("bob_live_%d@veza.test", nano)
	charlieEmail := fmt.Sprintf("charlie_live_%d@veza.test", nano)

	aliceName := fmt.Sprintf("alice_%d", nano)
	bobName := fmt.Sprintf("bob_%d", nano)
	charlieName := fmt.Sprintf("charlie_%d", nano)

	// 1. Create real users with full active state via auth service
	userA, _, err := authSvc.Register(ctx, auth.RegisterInput{
		Username:    aliceName,
		Email:       aliceEmail,
		Password:    "StrongP@ssw0rd!123",
		DisplayName: "Alice Live",
	})
	if err != nil {
		t.Fatalf("Failed to register Alice: %v", err)
	}

	userB, _, err := authSvc.Register(ctx, auth.RegisterInput{
		Username:    bobName,
		Email:       bobEmail,
		Password:    "StrongP@ssw0rd!123",
		DisplayName: "Bob Live",
	})
	if err != nil {
		t.Fatalf("Failed to register Bob: %v", err)
	}

	userC, _, err := authSvc.Register(ctx, auth.RegisterInput{
		Username:    charlieName,
		Email:       charlieEmail,
		Password:    "StrongP@ssw0rd!123",
		DisplayName: "Charlie Live",
	})
	if err != nil {
		t.Fatalf("Failed to register Charlie: %v", err)
	}

	aliceID := userA.ID
	bobID := userB.ID
	charlieID := userC.ID

	// Mark verified for immediate login
	_, err = database.ExecContext(ctx, `UPDATE users SET is_verified = TRUE WHERE id IN ($1, $2, $3)`, aliceID, bobID, charlieID)
	if err != nil {
		t.Fatalf("Failed to verify users: %v", err)
	}

	// 2. Real login, session generation, and logout verification
	_, sessAlice, err := authSvc.Login(ctx, aliceEmail, "StrongP@ssw0rd!123")
	if err != nil {
		t.Fatalf("Alice login failed: %v", err)
	}
	if sessAlice == nil || sessAlice.Token == "" {
		t.Fatal("Expected non-empty session token")
	}

	// Session validation
	userFromSess, err := authSvc.GetSession(ctx, sessAlice.Token)
	if err != nil || userFromSess.ID != aliceID {
		t.Fatalf("GetSession failed: expected Alice ID, got %v (err: %v)", userFromSess, err)
	}

	// 3. Direct 1:1 Messaging & Keyset Pagination
	conv1to1, err := msgSvc.GetOrCreateConversation(ctx, aliceID, bobID)
	if err != nil {
		t.Fatalf("Failed to create 1:1 conversation: %v", err)
	}

	ephem := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nonce := base64.StdEncoding.EncodeToString(make([]byte, 24))

	_, err = msgSvc.SendMessage(ctx, aliceID, conv1to1.ID, messaging.SendMessageInput{
		Ciphertext:   "ciphertext_1",
		IsEncrypted:  true,
		EphemeralKey: ephem,
		Nonce:        nonce,
	})
	if err != nil {
		t.Fatalf("Failed to send 1:1 message: %v", err)
	}

	msg2, err := msgSvc.SendMessage(ctx, bobID, conv1to1.ID, messaging.SendMessageInput{
		Ciphertext:   "ciphertext_2",
		IsEncrypted:  true,
		EphemeralKey: ephem,
		Nonce:        nonce,
	})
	if err != nil {
		t.Fatalf("Failed to send Bob's message: %v", err)
	}

	msgs, err := msgSvc.GetMessages(ctx, aliceID, conv1to1.ID, 10, nil, nil)
	if err != nil {
		t.Fatalf("Failed to get messages: %v", err)
	}
	if len(msgs) < 2 {
		t.Fatalf("Expected at least 2 messages, got %d", len(msgs))
	}

	// Keyset pagination stable tie-breaker check
	paginatedMsgs, err := msgSvc.GetMessages(ctx, aliceID, conv1to1.ID, 10, &msg2.CreatedAt, &msg2.ID)
	if err != nil {
		t.Fatalf("GetMessages pagination failed: %v", err)
	}
	for _, m := range paginatedMsgs {
		if m.ID == msg2.ID {
			t.Fatalf("Pagination cursor leak: page included cursor item %s", msg2.ID)
		}
	}

	// 4. Group Messaging: Create, Membership, Role Management & Invariants
	groupConv, err := msgSvc.CreateGroupConversation(ctx, aliceID, "Engineering Leadership", []uuid.UUID{bobID, charlieID})
	if err != nil {
		t.Fatalf("Failed to create group conversation: %v", err)
	}

	participants, err := msgSvc.GetConversationParticipants(ctx, groupConv.ID)
	if err != nil {
		t.Fatalf("Failed to get group participants: %v", err)
	}
	if len(participants) != 3 {
		t.Fatalf("Expected 3 participants in group, got %d", len(participants))
	}

	// Verify Alice is owner
	var ownerRole string
	err = database.QueryRowContext(ctx, `SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, groupConv.ID, aliceID).Scan(&ownerRole)
	if err != nil || ownerRole != "owner" {
		t.Fatalf("Expected Alice to be owner, got %s (err: %v)", ownerRole, err)
	}

	// 5. Atomic Group Owner Transfer (Finding M-05 Remediation)
	err = msgSvc.UpdateParticipantRole(ctx, groupConv.ID, aliceID, bobID, "owner")
	if err != nil {
		t.Fatalf("Failed to transfer group ownership to Bob: %v", err)
	}

	// Verify Bob is now owner, Alice demoted to admin
	var bobRole, aliceDemotedRole string
	_ = database.QueryRowContext(ctx, `SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, groupConv.ID, bobID).Scan(&bobRole)
	_ = database.QueryRowContext(ctx, `SELECT role FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, groupConv.ID, aliceID).Scan(&aliceDemotedRole)
	if bobRole != "owner" {
		t.Fatalf("Expected Bob to be owner, got %s", bobRole)
	}
	if aliceDemotedRole != "admin" {
		t.Fatalf("Expected Alice to be demoted to admin, got %s", aliceDemotedRole)
	}

	// 6. Member Removal (Bob removes Charlie)
	err = msgSvc.RemoveParticipantFromGroup(ctx, groupConv.ID, bobID, charlieID)
	if err != nil {
		t.Fatalf("Failed to remove Charlie from group: %v", err)
	}

	participantsAfterRemoval, err := msgSvc.GetConversationParticipants(ctx, groupConv.ID)
	if err != nil {
		t.Fatalf("Failed to get participants after removal: %v", err)
	}
	if len(participantsAfterRemoval) != 2 {
		t.Fatalf("Expected 2 participants after Charlie's removal, got %d", len(participantsAfterRemoval))
	}
	for _, p := range participantsAfterRemoval {
		if p == charlieID {
			t.Fatalf("Charlie was not removed from group participants list")
		}
	}

	// 7. View-Once File Lifecycle & CSRF Consumption
	fileID := uuid.New()
	_, err = database.ExecContext(ctx, `
		INSERT INTO files (id, owner_id, conversation_id, original_name, mime_type, size_bytes, github_path, is_view_once)
		VALUES ($1, $2, $3, 'secret_memo.png', 'image/png', 1024, 'dummy_path', TRUE)
	`, fileID, aliceID, groupConv.ID)
	if err != nil {
		t.Fatalf("Failed to insert view-once file: %v", err)
	}

	// Bob claims and consumes view-once file
	claimedRec, err := filesSvc.ConsumeViewOnce(ctx, bobID, fileID)
	if err != nil {
		t.Fatalf("ConsumeViewOnce failed: %v", err)
	}
	if claimedRec.ConsumedAt == nil || claimedRec.ConsumedBy == nil || *claimedRec.ConsumedBy != bobID {
		t.Fatalf("Expected ConsumedAt and ConsumedBy=Bob after consumption, got %v", claimedRec)
	}

	// Replay must be rejected!
	_, err = filesSvc.ConsumeViewOnce(ctx, bobID, fileID)
	if err == nil {
		t.Fatalf("Vulnerability: second view-once consumption should have failed")
	}

	// 8. Concurrent Membership Serializability (Finding M-06 Remediation)
	var wg sync.WaitGroup
	var joinSuccessCount int32
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(workerIdx int) {
			defer wg.Done()
			joinerEmail := fmt.Sprintf("joiner_%d_%d@veza.test", nano, workerIdx)
			joinerUser, _, regErr := authSvc.Register(ctx, auth.RegisterInput{
				Username:    fmt.Sprintf("joiner_%d_%d", nano, workerIdx),
				Email:       joinerEmail,
				Password:    "StrongP@ssw0rd!123",
				DisplayName: "Joiner",
			})
			if regErr != nil {
				return
			}
			_, _ = database.ExecContext(ctx, `UPDATE users SET is_verified = TRUE WHERE id = $1`, joinerUser.ID)

			_, addErr := msgSvc.AddParticipantsToGroup(ctx, groupConv.ID, bobID, []uuid.UUID{joinerUser.ID})
			if addErr == nil {
				atomic.AddInt32(&joinSuccessCount, 1)
			}
		}(i)
	}
	wg.Wait()

	if atomic.LoadInt32(&joinSuccessCount) == 0 {
		t.Fatalf("Expected at least some successful concurrent joins, got 0")
	}
}
