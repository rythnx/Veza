// Package auth implements user authentication for VEZA.
//
// Security decisions:
//   - Passwords hashed with Argon2id (time=3, memory=65536 KiB, threads=4, tagLen=32).
//   - OTPs are 6-digit random codes; stored as Argon2id hashes (lighter params).
//   - Session tokens are 32-byte cryptographically random values stored as SHA-256 hex hash.
//   - All timing-sensitive comparisons use constant-time functions.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/rythnx/Veza/backend/internal/db"
	"golang.org/x/crypto/argon2"
)

// ─── Errors ───────────────────────────────────────────────────────────────────

var (
	ErrUserNotFound        = errors.New("user not found")
	ErrUsernameTaken       = errors.New("username already taken")
	ErrEmailTaken          = errors.New("email already registered")
	ErrInvalidCredentials  = errors.New("invalid credentials")
	ErrNotVerified         = errors.New("email not verified")
	ErrOTPInvalid          = errors.New("invalid or expired OTP")
	ErrOTPMaxAttempts      = errors.New("too many OTP attempts")
	ErrSessionNotFound     = errors.New("session not found or expired")
	ErrWeakPassword        = errors.New("password does not meet requirements")
	ErrInvalidUsername     = errors.New("username must be 3-30 lowercase characters (letters, digits, underscores, hyphens)")
	ErrInvalidEmail        = errors.New("invalid email address format")
	ErrInvalidDisplayName  = errors.New("display name must be 1 to 50 characters")
	ErrInvalidTagline      = errors.New("tagline must be at most 160 characters")
	ErrInvalidBirthday     = errors.New("birthday must be in YYYY-MM-DD format between 1900 and today")
	ErrResendCooldown      = errors.New("please wait before requesting another verification code")
	ErrResendLimitExceeded = errors.New("maximum verification requests exceeded for today")
	ErrOverloaded          = errors.New("server is overloaded; please try again shortly")
	ErrAccountLocked       = errors.New("account temporarily locked due to multiple failed login attempts")
	ErrAccountDeleting     = errors.New("account is scheduled for deletion")
)

// Bounded concurrency semaphore for heavy Argon2id operations (max 4 concurrent)
var argon2Semaphore = make(chan struct{}, 4)

func acquireArgon2(ctx context.Context) (func(), error) {
	select {
	case argon2Semaphore <- struct{}{}:
		return func() { <-argon2Semaphore }, nil
	default:
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	select {
	case argon2Semaphore <- struct{}{}:
		return func() { <-argon2Semaphore }, nil
	case <-timeoutCtx.Done():
		return nil, ErrOverloaded
	}
}

// ─── Argon2id parameters ──────────────────────────────────────────────────────

const (
	argon2Time    = 3
	argon2Memory  = 64 * 1024 // 64 MiB
	argon2Threads = 4
	argon2KeyLen  = 32

	// Lighter params for OTP hashing (short-lived, low-value secret)
	otpArgon2Time    = 1
	otpArgon2Memory  = 16 * 1024 // 16 MiB
	otpArgon2Threads = 2
	otpArgon2KeyLen  = 32

	sessionTokenBytes = 32
	sessionDuration   = 30 * 24 * time.Hour // 30 days
)

// ─── Domain types ─────────────────────────────────────────────────────────────

// User is the authenticated user representation returned by auth operations.
type User struct {
	ID           uuid.UUID
	Username     string
	Email        string
	DisplayName  string
	Tagline      string
	Birthday     string
	AvatarFileID *uuid.UUID
	IsVerified   bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Session represents an active authenticated session.
type Session struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	Token     string // raw opaque token — only given to the client once at login
	ExpiresAt time.Time
	CreatedAt time.Time
}

// RegisterInput holds validated registration data.
type RegisterInput struct {
	Username    string
	Email       string
	Password    string
	DisplayName string
}

// ─── Service ──────────────────────────────────────────────────────────────────

const maxSessionCacheEntries = 10000

type cachedSession struct {
	user      User
	expiresAt time.Time
}

// OutboxEnqueuer represents an asynchronous email delivery queue service.
type OutboxEnqueuer interface {
	Enqueue(ctx context.Context, tx *sql.Tx, userID uuid.UUID, toEmail, displayName, purpose, otp string) error
	Notify()
}

const sessionRevocationChannel = "session_revocations"

type revocationMessage struct {
	Type      string `json:"type"` // "token_hash", "user_id", "all"
	TokenHash string `json:"token_hash,omitempty"`
	UserID    string `json:"user_id,omitempty"`
}

// Service handles all authentication logic.
type Service struct {
	db              *db.DB
	otpExpiryMins   int
	otpMaxAttempts  int
	sessionMu       sync.RWMutex
	sessionCache    map[string]cachedSession // key: token_hash
	stopCleanup     chan struct{}
	outbox          OutboxEnqueuer
	listener        *pq.Listener
	listenerHealthy atomic.Bool
}

// SetOutbox configures an asynchronous outbox queue for sending transactional emails.
func (s *Service) SetOutbox(outbox OutboxEnqueuer) {
	s.outbox = outbox
}

// Outbox returns the configured OutboxEnqueuer, if any.
func (s *Service) Outbox() OutboxEnqueuer {
	return s.outbox
}

// NewService creates an auth.Service with bounded memory and periodic session cache cleanup.
func NewService(database *db.DB, otpExpiryMins, otpMaxAttempts int) *Service {
	s := &Service{
		db:             database,
		otpExpiryMins:  otpExpiryMins,
		otpMaxAttempts: otpMaxAttempts,
		sessionCache:   make(map[string]cachedSession),
		stopCleanup:    make(chan struct{}),
	}
	s.listenerHealthy.Store(true)

	// Periodic cleanup of expired sessions to prevent unbounded memory growth
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.PurgeExpiredSessions()
			case <-s.stopCleanup:
				return
			}
		}
	}()

	return s
}

// StartSessionRevocationListener starts listening for cross-instance session revocation notifications.
// Channel: session_revocations.
func (s *Service) StartSessionRevocationListener(connStr string) error {
	listener := pq.NewListener(connStr, 10*time.Second, time.Minute, func(ev pq.ListenerEventType, err error) {
		if err != nil {
			s.listenerHealthy.Store(false)
		} else if ev == pq.ListenerEventConnected {
			s.listenerHealthy.Store(true)
		} else if ev == pq.ListenerEventDisconnected || ev == pq.ListenerEventConnectionAttemptFailed {
			s.listenerHealthy.Store(false)
		}
	})

	if err := listener.Listen(sessionRevocationChannel); err != nil {
		s.listenerHealthy.Store(false)
		return fmt.Errorf("listen %s: %w", sessionRevocationChannel, err)
	}

	s.listener = listener
	s.listenerHealthy.Store(true)

	go func() {
		for {
			select {
			case n := <-listener.Notify:
				if n == nil {
					continue
				}
				s.handleRevocationNotification(n.Extra)
			case <-s.stopCleanup:
				_ = listener.Close()
				return
			}
		}
	}()

	return nil
}

func (s *Service) handleRevocationNotification(extra string) {
	var msg revocationMessage
	if err := json.Unmarshal([]byte(extra), &msg); err != nil {
		return
	}

	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()

	switch msg.Type {
	case "token_hash":
		delete(s.sessionCache, msg.TokenHash)
	case "user_id":
		uid, err := uuid.Parse(msg.UserID)
		if err == nil {
			for k, v := range s.sessionCache {
				if v.user.ID == uid {
					delete(s.sessionCache, k)
				}
			}
		}
	case "all":
		s.sessionCache = make(map[string]cachedSession)
	}
}

func (s *Service) publishRevocation(ctx context.Context, msg revocationMessage) {
	b, err := json.Marshal(msg)
	if err != nil {
		return
	}
	_, _ = s.db.ExecContext(ctx, "SELECT pg_notify($1, $2)", sessionRevocationChannel, string(b))
}

// AccountKey computes a stable normalized SHA-256 hash key for an account identifier (email).
func AccountKey(email string) string {
	norm := strings.ToLower(strings.TrimSpace(email))
	h := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(h[:])
}

// CheckAccountRateLimit inspects the login_attempts table for active lockouts.
func (s *Service) CheckAccountRateLimit(ctx context.Context, accKey string) error {
	var (
		failedAttempts int
		lockedUntil    sql.NullTime
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT failed_attempts, locked_until
		FROM login_attempts
		WHERE account_key = $1
	`, accKey).Scan(&failedAttempts, &lockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check login rate limit: %w", err)
	}

	if lockedUntil.Valid && time.Now().Before(lockedUntil.Time) {
		remaining := time.Until(lockedUntil.Time).Round(time.Second)
		if remaining < time.Second {
			remaining = time.Second
		}
		return fmt.Errorf("%w: please try again in %v", ErrAccountLocked, remaining)
	}
	return nil
}

// RecordFailedLogin records a failed login attempt and calculates progressive cooldowns:
// 5 attempts = 1 minute, 8 attempts = 5 minutes, 10 attempts = 15 minutes.
func (s *Service) RecordFailedLogin(ctx context.Context, accKey string) {
	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO login_attempts (account_key, failed_attempts, last_failed_at, locked_until)
		VALUES ($1, 1, now(), NULL)
		ON CONFLICT (account_key) DO UPDATE
		SET failed_attempts = login_attempts.failed_attempts + 1,
		    last_failed_at = now(),
		    locked_until = CASE
		        WHEN login_attempts.failed_attempts + 1 >= 10 THEN now() + INTERVAL '15 minutes'
		        WHEN login_attempts.failed_attempts + 1 >= 8 THEN now() + INTERVAL '5 minutes'
		        WHEN login_attempts.failed_attempts + 1 >= 5 THEN now() + INTERVAL '1 minute'
		        ELSE NULL
		    END
	`, accKey)
}

// ResetAccountRateLimit clears the failed attempt counter on successful authentication.
func (s *Service) ResetAccountRateLimit(ctx context.Context, accKey string) {
	_, _ = s.db.ExecContext(ctx, "DELETE FROM login_attempts WHERE account_key = $1", accKey)
}

// PurgeExpiredSessions actively removes expired sessions from the in-memory cache.
func (s *Service) PurgeExpiredSessions() int {
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	now := time.Now()
	purged := 0
	for k, v := range s.sessionCache {
		if now.After(v.expiresAt) {
			delete(s.sessionCache, k)
			purged++
		}
	}
	return purged
}

// InvalidateUserCache clears cached session entries for a specific user ID so profile changes reflect immediately.
func (s *Service) InvalidateUserCache(userID uuid.UUID) {
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	for k, v := range s.sessionCache {
		if v.user.ID == userID {
			delete(s.sessionCache, k)
		}
	}
}

// Close stops background cleanup goroutines.
func (s *Service) Close() {
	select {
	case <-s.stopCleanup:
	default:
		close(s.stopCleanup)
	}
	if s.listener != nil {
		_ = s.listener.Close()
	}
}

// ─── Registration ─────────────────────────────────────────────────────────────

// Register creates a new unverified user account and returns the OTP to send.
// If an outbox queue is configured, the OTP email job is enqueued atomically in the same transaction.
func (s *Service) Register(ctx context.Context, in RegisterInput) (*User, string, error) {
	in.Username = strings.ToLower(strings.TrimSpace(in.Username))
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	in.DisplayName = strings.TrimSpace(in.DisplayName)

	if err := ValidateUsername(in.Username); err != nil {
		return nil, "", err
	}
	if err := ValidateEmail(in.Email); err != nil {
		return nil, "", err
	}
	if err := ValidatePassword(in.Password); err != nil {
		return nil, "", err
	}
	if in.DisplayName != "" {
		if err := ValidateDisplayName(in.DisplayName); err != nil {
			return nil, "", err
		}
	} else {
		in.DisplayName = in.Username
	}

	// Fast pre-Argon2id duplicate check:
	// If a verified user already exists with this email or username, reject immediately
	// in <1ms without burning ~89ms of heavy Argon2id CPU hashing.
	var existingVerifiedEmail bool
	var existingVerifiedUsername bool
	rows, err := s.db.QueryContext(ctx, `
		SELECT email = $1 AS email_match, username = $2 AS username_match
		FROM users
		WHERE (email = $1 OR username = $2) AND is_verified = TRUE
		LIMIT 2
	`, in.Email, in.Username)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var emailMatch, userMatch bool
			if scanErr := rows.Scan(&emailMatch, &userMatch); scanErr == nil {
				if emailMatch {
					existingVerifiedEmail = true
				}
				if userMatch {
					existingVerifiedUsername = true
				}
			}
		}
		if err := rows.Err(); err != nil {
			return nil, "", fmt.Errorf("auth.Register check user: %w", err)
		}
	}
	if existingVerifiedEmail {
		return nil, "", ErrEmailTaken
	}
	if existingVerifiedUsername {
		return nil, "", ErrUsernameTaken
	}

	release, err := acquireArgon2(ctx)
	if err != nil {
		return nil, "", err
	}
	hash, err := hashPassword(in.Password)
	release()
	if err != nil {
		return nil, "", fmt.Errorf("register: hash password: %w", err)
	}

	displayName := in.DisplayName

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", fmt.Errorf("register: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	// If an unverified user account exists with the same email or username (e.g. from an
	// unverified signup attempt where the code expired or was not entered), clean it up so
	// the user can re-register cleanly without receiving a false "already registered" error.
	_, err = tx.ExecContext(ctx, `
		DELETE FROM users
		WHERE (email = $1 OR username = $2) AND is_verified = FALSE
	`, in.Email, in.Username)
	if err != nil {
		return nil, "", fmt.Errorf("register: cleanup unverified: %w", err)
	}

	var user User
	err = tx.QueryRowContext(ctx, `
		INSERT INTO users (username, email, password_hash, display_name)
		VALUES ($1, $2, $3, $4)
		RETURNING id, username, email, display_name, COALESCE(tagline, ''), is_verified, created_at, updated_at
	`, in.Username, in.Email, hash, displayName).Scan(
		&user.ID, &user.Username, &user.Email,
		&user.DisplayName, &user.Tagline, &user.IsVerified,
		&user.CreatedAt, &user.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err, "users_username_key") {
			return nil, "", ErrUsernameTaken
		}
		if isUniqueViolation(err, "users_email_key") {
			return nil, "", ErrEmailTaken
		}
		return nil, "", fmt.Errorf("register: insert user: %w", err)
	}

	otp, otpHash, err := generateOTP()
	if err != nil {
		return nil, "", fmt.Errorf("register: generate otp: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO email_verifications (user_id, purpose, otp_hash, expires_at)
		VALUES ($1, 'registration', $2, $3)
	`, user.ID, otpHash, time.Now().Add(time.Duration(s.otpExpiryMins)*time.Minute))
	if err != nil {
		return nil, "", fmt.Errorf("register: insert otp: %w", err)
	}

	// Atomically enqueue email in the durable outbox if configured
	if s.outbox != nil {
		if err := s.outbox.Enqueue(ctx, tx, user.ID, user.Email, user.DisplayName, "registration", otp); err != nil {
			return nil, "", fmt.Errorf("register: enqueue outbox: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, "", fmt.Errorf("register: commit: %w", err)
	}

	if s.outbox != nil {
		s.outbox.Notify()
	}

	return &user, otp, nil
}

// VerifyEmail validates the OTP for registration and marks the user as verified.
// Returns the user and a new session on success.
func (s *Service) VerifyEmail(ctx context.Context, userID uuid.UUID, otp string) (*User, *Session, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("verifyEmail: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var ev struct {
		ID           uuid.UUID
		OTPHash      string
		ExpiresAt    time.Time
		UsedAt       sql.NullTime
		AttemptCount int
	}
	err = tx.QueryRowContext(ctx, `
		SELECT id, otp_hash, expires_at, used_at, attempt_count
		FROM email_verifications
		WHERE user_id = $1 AND purpose = 'registration'
		ORDER BY created_at DESC
		LIMIT 1
		FOR UPDATE
	`, userID).Scan(&ev.ID, &ev.OTPHash, &ev.ExpiresAt, &ev.UsedAt, &ev.AttemptCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrOTPInvalid
	}
	if err != nil {
		return nil, nil, fmt.Errorf("verifyEmail: query otp: %w", err)
	}

	if ev.UsedAt.Valid || time.Now().After(ev.ExpiresAt) {
		return nil, nil, ErrOTPInvalid
	}
	if ev.AttemptCount >= s.otpMaxAttempts {
		return nil, nil, ErrOTPMaxAttempts
	}

	// Increment attempt count before checking — prevents timing oracle
	_, err = tx.ExecContext(ctx, `
		UPDATE email_verifications SET attempt_count = attempt_count + 1 WHERE id = $1
	`, ev.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("verifyEmail: increment attempts: %w", err)
	}

	if !verifyOTP(otp, ev.OTPHash) {
		if err2 := tx.Commit(); err2 != nil {
			return nil, nil, fmt.Errorf("verifyEmail: commit attempt: %w", err2)
		}
		return nil, nil, ErrOTPInvalid
	}

	// Mark OTP as used and user as verified
	_, err = tx.ExecContext(ctx, `
		UPDATE email_verifications SET used_at = now() WHERE id = $1
	`, ev.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("verifyEmail: mark used: %w", err)
	}

	var user User
	err = tx.QueryRowContext(ctx, `
		UPDATE users SET is_verified = TRUE, updated_at = now()
		WHERE id = $1 AND account_status = 'active'
		RETURNING id, username, email, display_name, tagline, avatar_file_id, is_verified, created_at, updated_at
	`, userID).Scan(
		&user.ID, &user.Username, &user.Email,
		&user.DisplayName, &user.Tagline, &user.AvatarFileID,
		&user.IsVerified, &user.CreatedAt, &user.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrUserNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("verifyEmail: update user: %w", err)
	}

	sess, err := createSessionTx(ctx, tx, user.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("verifyEmail: create session: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("verifyEmail: commit: %w", err)
	}

	return &user, sess, nil
}

// ResendVerification generates and sends a new verification OTP for an unverified user.
// Returns (user, otp, nil) on success. If the email is unknown or already verified,
// returns (nil, "", nil) to prevent email enumeration.
// Rate limited: enforces 60-second cooldown and max 10 requests per 24 hours.
func (s *Service) ResendVerification(ctx context.Context, email string) (*User, string, error) {
	email = strings.ToLower(strings.TrimSpace(email))

	var user User
	err := s.db.QueryRowContext(ctx, `
		SELECT id, username, email, display_name, tagline, avatar_file_id, is_verified, created_at, updated_at
		FROM users WHERE email = $1 AND account_status = 'active'
	`, email).Scan(
		&user.ID, &user.Username, &user.Email,
		&user.DisplayName, &user.Tagline, &user.AvatarFileID,
		&user.IsVerified, &user.CreatedAt, &user.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		// Silent success: prevent user enumeration
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("resendVerification: query user: %w", err)
	}

	// If already verified, do nothing (prevent OTP flooding / enumeration)
	if user.IsVerified {
		return nil, "", nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", fmt.Errorf("resendVerification: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	// Check 60-second cooldown
	var latestCreatedAt sql.NullTime
	err = tx.QueryRowContext(ctx, `
		SELECT created_at FROM email_verifications
		WHERE user_id = $1 AND purpose = 'registration'
		ORDER BY created_at DESC LIMIT 1
	`, user.ID).Scan(&latestCreatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, "", fmt.Errorf("resendVerification: check cooldown: %w", err)
	}
	if latestCreatedAt.Valid && time.Since(latestCreatedAt.Time) < 60*time.Second {
		return nil, "", ErrResendCooldown
	}

	// Check 24-hour limit (max 10 resends)
	var dailyCount int
	err = tx.QueryRowContext(ctx, `
		SELECT count(*) FROM email_verifications
		WHERE user_id = $1 AND purpose = 'registration' AND created_at > now() - INTERVAL '24 hours'
	`, user.ID).Scan(&dailyCount)
	if err != nil {
		return nil, "", fmt.Errorf("resendVerification: check daily count: %w", err)
	}
	if dailyCount >= 10 {
		return nil, "", ErrResendLimitExceeded
	}

	// Invalidate previous unconsumed verification OTPs
	_, err = tx.ExecContext(ctx, `
		UPDATE email_verifications SET used_at = now()
		WHERE user_id = $1 AND purpose = 'registration' AND used_at IS NULL
	`, user.ID)
	if err != nil {
		return nil, "", fmt.Errorf("resendVerification: invalidate old otps: %w", err)
	}

	// Generate fresh OTP
	otp, otpHash, err := generateOTP()
	if err != nil {
		return nil, "", fmt.Errorf("resendVerification: generate otp: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO email_verifications (user_id, purpose, otp_hash, expires_at)
		VALUES ($1, 'registration', $2, $3)
	`, user.ID, otpHash, time.Now().Add(time.Duration(s.otpExpiryMins)*time.Minute))
	if err != nil {
		return nil, "", fmt.Errorf("resendVerification: insert otp: %w", err)
	}

	if s.outbox != nil {
		if err := s.outbox.Enqueue(ctx, tx, user.ID, user.Email, user.DisplayName, "registration", otp); err != nil {
			return nil, "", fmt.Errorf("resendVerification: enqueue outbox: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, "", fmt.Errorf("resendVerification: commit: %w", err)
	}

	if s.outbox != nil {
		s.outbox.Notify()
	}

	return &user, otp, nil
}

// ─── Login ────────────────────────────────────────────────────────────────────

// Login authenticates a user by email and password and creates a session.
func (s *Service) Login(ctx context.Context, email, password string) (*User, *Session, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	accKey := AccountKey(email)

	// Enforce account-based rate limiting before executing expensive password verification
	if err := s.CheckAccountRateLimit(ctx, accKey); err != nil {
		return nil, nil, err
	}

	var user User
	var passwordHash string
	var accountStatus string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, username, email, password_hash, display_name, tagline,
		       avatar_file_id, is_verified, COALESCE(account_status, 'active'), created_at, updated_at
		FROM users WHERE email = $1
	`, email).Scan(
		&user.ID, &user.Username, &user.Email, &passwordHash,
		&user.DisplayName, &user.Tagline, &user.AvatarFileID,
		&user.IsVerified, &accountStatus, &user.CreatedAt, &user.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		// Acquire Argon2 ONLY for dummy verify to equalize timing without holding semaphore over DB query
		release, aerr := acquireArgon2(ctx)
		if aerr != nil {
			return nil, nil, aerr
		}
		dummyVerifyPassword(password)
		release()

		// Record failed attempt for non-existent account to prevent enumeration & distributed hammering
		s.RecordFailedLogin(ctx, accKey)
		return nil, nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, nil, fmt.Errorf("login: query user: %w", err)
	}

	// Acquire Argon2 ONLY for password verification
	release, aerr := acquireArgon2(ctx)
	if aerr != nil {
		return nil, nil, aerr
	}
	valid := verifyPassword(password, passwordHash)
	release()

	if !valid || accountStatus != "active" {
		s.RecordFailedLogin(ctx, accKey)
		return nil, nil, ErrInvalidCredentials
	}

	if !user.IsVerified {
		return nil, nil, ErrNotVerified
	}

	// Reset account rate limit on successful authentication
	s.ResetAccountRateLimit(ctx, accKey)

	sess, err := s.createSession(ctx, user.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("login: create session: %w", err)
	}

	return &user, sess, nil
}

// VerifyUserPassword verifies that the supplied password matches the stored Argon2id hash for the given user ID.
func (s *Service) VerifyUserPassword(ctx context.Context, userID uuid.UUID, password string) error {
	var passwordHash string
	err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&passwordHash)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			release, aerr := acquireArgon2(ctx)
			if aerr != nil {
				return aerr
			}
			dummyVerifyPassword(password)
			release()
			return ErrInvalidCredentials
		}
		return fmt.Errorf("verify password: query user: %w", err)
	}

	release, aerr := acquireArgon2(ctx)
	if aerr != nil {
		return aerr
	}
	valid := verifyPassword(password, passwordHash)
	release()

	if !valid {
		return ErrInvalidCredentials
	}
	return nil
}

// ─── Session management ───────────────────────────────────────────────────────

// GetSession looks up an active session by its raw token.
// Caches verified sessions in memory for up to 30 seconds to minimize DB connection load.
// If the cross-instance revocation listener is disconnected or unavailable, bypasses cache
// to guarantee immediate consistency across instances.
func (s *Service) GetSession(ctx context.Context, rawToken string) (*User, error) {
	hash := hashToken(rawToken)

	if s.listenerHealthy.Load() {
		s.sessionMu.RLock()
		cached, ok := s.sessionCache[hash]
		s.sessionMu.RUnlock()
		if ok && time.Now().Before(cached.expiresAt) {
			u := cached.user
			return &u, nil
		}
	}

	var user User
	var sesExpiresAt time.Time
	err := s.db.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.email, u.display_name, u.tagline, COALESCE(u.birthday, ''),
		       u.avatar_file_id, u.is_verified, u.created_at, u.updated_at,
		       ses.expires_at
		FROM sessions ses
		JOIN users u ON u.id = ses.user_id
		WHERE ses.token_hash = $1
		  AND ses.expires_at > now()
		  AND ses.revoked_at IS NULL
		  AND u.account_status = 'active'
	`, hash).Scan(
		&user.ID, &user.Username, &user.Email,
		&user.DisplayName, &user.Tagline, &user.Birthday, &user.AvatarFileID,
		&user.IsVerified, &user.CreatedAt, &user.UpdatedAt,
		&sesExpiresAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		s.sessionMu.Lock()
		delete(s.sessionCache, hash)
		s.sessionMu.Unlock()
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("getSession: %w", err)
	}

	// Cache session for up to 30 seconds or session expiry, whichever is sooner
	ttl := 30 * time.Second
	cacheExp := time.Now().Add(ttl)
	if sesExpiresAt.Before(cacheExp) {
		cacheExp = sesExpiresAt
	}

	s.sessionMu.Lock()
	// Enforce the cache size bound on write. If the cache is at capacity, skip caching this entry.
	// PurgeExpiredSessions runs every minute, but under a burst of new unique tokens the cache could
	// otherwise temporarily exceed maxSessionCacheEntries without this guard.
	if len(s.sessionCache) < maxSessionCacheEntries {
		s.sessionCache[hash] = cachedSession{
			user:      user,
			expiresAt: cacheExp,
		}
	}
	s.sessionMu.Unlock()

	return &user, nil
}

// Logout revokes a session by its raw token.
func (s *Service) Logout(ctx context.Context, rawToken string) error {
	hash := hashToken(rawToken)

	s.sessionMu.Lock()
	delete(s.sessionCache, hash)
	s.sessionMu.Unlock()

	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE token_hash = $1 AND revoked_at IS NULL
	`, hash)

	s.publishRevocation(ctx, revocationMessage{
		Type:      "token_hash",
		TokenHash: hash,
	})

	return err
}

// RevokeAllUserSessions revokes every active session for a user (e.g. after password reset).
func (s *Service) RevokeAllUserSessions(ctx context.Context, userID uuid.UUID) error {
	s.sessionMu.Lock()
	for k, v := range s.sessionCache {
		if v.user.ID == userID {
			delete(s.sessionCache, k)
		}
	}
	s.sessionMu.Unlock()

	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE user_id = $1 AND revoked_at IS NULL
	`, userID)

	s.publishRevocation(ctx, revocationMessage{
		Type:   "user_id",
		UserID: userID.String(),
	})

	return err
}

// IsUserActive returns true if the user exists and has account_status = 'active'.
func (s *Service) IsUserActive(ctx context.Context, userID uuid.UUID) (bool, error) {
	var status string
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(account_status, 'active') FROM users WHERE id = $1`, userID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("isUserActive: %w", err)
	}
	return status == "active", nil
}

// SessionInfo models public metadata for active user sessions.
type SessionInfo struct {
	ID           uuid.UUID `json:"id"`
	Current      bool      `json:"current"`
	DeviceName   string    `json:"device_name"`
	UserAgent    string    `json:"user_agent,omitempty"`
	IPAddress    string    `json:"ip_address,omitempty"`
	LastActiveAt time.Time `json:"last_active_at"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// ListSessions returns all active, non-revoked sessions for the given user.
func (s *Service) ListSessions(ctx context.Context, userID uuid.UUID, currentRawToken string) ([]SessionInfo, error) {
	currentHash := hashToken(currentRawToken)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, token_hash, COALESCE(device_name, 'Web Browser'), COALESCE(user_agent, ''), COALESCE(ip_address, ''), COALESCE(last_active_at, created_at), created_at, expires_at
		FROM sessions
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
		ORDER BY created_at DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []SessionInfo
	for rows.Next() {
		var si SessionInfo
		var tokenHash string
		if err := rows.Scan(&si.ID, &tokenHash, &si.DeviceName, &si.UserAgent, &si.IPAddress, &si.LastActiveAt, &si.CreatedAt, &si.ExpiresAt); err != nil {
			return nil, err
		}
		si.Current = (tokenHash == currentHash)
		sessions = append(sessions, si)
	}
	return sessions, rows.Err()
}

// RevokeSessionByID revokes a specific session for a user.
func (s *Service) RevokeSessionByID(ctx context.Context, userID, sessionID uuid.UUID) error {
	s.sessionMu.Lock()
	for k, v := range s.sessionCache {
		if v.user.ID == userID {
			delete(s.sessionCache, k)
		}
	}
	s.sessionMu.Unlock()

	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
	`, sessionID, userID)

	s.publishRevocation(ctx, revocationMessage{
		Type:   "user_id",
		UserID: userID.String(),
	})

	return err
}

// ─── Password reset ───────────────────────────────────────────────────────────

// ForgotPassword generates a password-reset OTP for the given email.
// Returns (user, otp, nil) on success. If the email is unknown, returns (nil, "", nil)
// — intentionally identical response to prevent email enumeration.
// Enforces 60-second cooldown, max 5 daily requests, serializes concurrent requests
// via SELECT ... FOR UPDATE, and invalidates old unconsumed password-reset OTPs.
func (s *Service) ForgotPassword(ctx context.Context, email string) (*User, string, error) {
	email = strings.ToLower(strings.TrimSpace(email))

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", fmt.Errorf("forgotPassword: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var user User
	err = tx.QueryRowContext(ctx, `
		SELECT id, username, email, display_name FROM users WHERE email = $1 AND account_status = 'active' FOR UPDATE
	`, email).Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil // silent: don't reveal whether email is registered
	}
	if err != nil {
		return nil, "", fmt.Errorf("forgotPassword: query: %w", err)
	}

	// 1. Check 60-second cooldown
	var latestCreatedAt sql.NullTime
	err = tx.QueryRowContext(ctx, `
		SELECT created_at FROM email_verifications
		WHERE user_id = $1 AND purpose = 'password_reset'
		ORDER BY created_at DESC LIMIT 1
	`, user.ID).Scan(&latestCreatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, "", fmt.Errorf("forgotPassword: check cooldown: %w", err)
	}
	if latestCreatedAt.Valid && time.Since(latestCreatedAt.Time) < 60*time.Second {
		return nil, "", ErrResendCooldown
	}

	// 2. Check 24-hour limit (max 5 password resets per 24 hours)
	var dailyCount int
	err = tx.QueryRowContext(ctx, `
		SELECT count(*) FROM email_verifications
		WHERE user_id = $1 AND purpose = 'password_reset' AND created_at > now() - INTERVAL '24 hours'
	`, user.ID).Scan(&dailyCount)
	if err != nil {
		return nil, "", fmt.Errorf("forgotPassword: check daily count: %w", err)
	}
	if dailyCount >= 5 {
		return nil, "", ErrResendLimitExceeded
	}

	// 3. Invalidate previous unconsumed password-reset OTPs
	_, err = tx.ExecContext(ctx, `
		UPDATE email_verifications SET used_at = now()
		WHERE user_id = $1 AND purpose = 'password_reset' AND used_at IS NULL
	`, user.ID)
	if err != nil {
		return nil, "", fmt.Errorf("forgotPassword: invalidate old otps: %w", err)
	}

	// 4. Generate fresh OTP
	otp, otpHash, err := generateOTP()
	if err != nil {
		return nil, "", fmt.Errorf("forgotPassword: generate otp: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO email_verifications (user_id, purpose, otp_hash, expires_at)
		VALUES ($1, 'password_reset', $2, $3)
	`, user.ID, otpHash, time.Now().Add(time.Duration(s.otpExpiryMins)*time.Minute))
	if err != nil {
		return nil, "", fmt.Errorf("forgotPassword: insert otp: %w", err)
	}

	if s.outbox != nil {
		if err := s.outbox.Enqueue(ctx, tx, user.ID, user.Email, user.DisplayName, "password_reset", otp); err != nil {
			return nil, "", fmt.Errorf("forgotPassword: enqueue outbox: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, "", fmt.Errorf("forgotPassword: commit: %w", err)
	}

	if s.outbox != nil {
		s.outbox.Notify()
	}

	return &user, otp, nil
}

// ResetPassword verifies the OTP and sets a new password. Returns the user ID on success.
func (s *Service) ResetPassword(ctx context.Context, email, otp, newPassword string) (uuid.UUID, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if err := ValidatePassword(newPassword); err != nil {
		return uuid.Nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, fmt.Errorf("resetPassword: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var userID uuid.UUID
	err = tx.QueryRowContext(ctx, `SELECT id FROM users WHERE email = $1 AND account_status = 'active'`, email).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, ErrUserNotFound
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("resetPassword: query user: %w", err)
	}

	var ev struct {
		ID           uuid.UUID
		OTPHash      string
		ExpiresAt    time.Time
		UsedAt       sql.NullTime
		AttemptCount int
	}
	err = tx.QueryRowContext(ctx, `
		SELECT id, otp_hash, expires_at, used_at, attempt_count
		FROM email_verifications
		WHERE user_id = $1 AND purpose = 'password_reset'
		ORDER BY created_at DESC LIMIT 1 FOR UPDATE
	`, userID).Scan(&ev.ID, &ev.OTPHash, &ev.ExpiresAt, &ev.UsedAt, &ev.AttemptCount)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, ErrOTPInvalid
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("resetPassword: query otp: %w", err)
	}

	if ev.UsedAt.Valid || time.Now().After(ev.ExpiresAt) {
		return uuid.Nil, ErrOTPInvalid
	}
	if ev.AttemptCount >= s.otpMaxAttempts {
		return uuid.Nil, ErrOTPMaxAttempts
	}

	_, err = tx.ExecContext(ctx, `UPDATE email_verifications SET attempt_count = attempt_count + 1 WHERE id = $1`, ev.ID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("resetPassword: increment attempts: %w", err)
	}

	if !verifyOTP(otp, ev.OTPHash) {
		if commitErr := tx.Commit(); commitErr != nil {
			return uuid.Nil, fmt.Errorf("resetPassword: commit attempt count: %w", commitErr)
		}
		return uuid.Nil, ErrOTPInvalid
	}

	release, err := acquireArgon2(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	newHash, err := hashPassword(newPassword)
	release()
	if err != nil {
		return uuid.Nil, fmt.Errorf("resetPassword: hash: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2
	`, newHash, userID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("resetPassword: update password: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE email_verifications SET used_at = now() WHERE id = $1
	`, ev.ID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("resetPassword: mark otp used: %w", err)
	}

	// Revoke all existing sessions
	_, err = tx.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL
	`, userID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("resetPassword: revoke sessions: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return uuid.Nil, err
	}

	// Invalidate in-memory session cache for this user
	s.sessionMu.Lock()
	for k, v := range s.sessionCache {
		if v.user.ID == userID {
			delete(s.sessionCache, k)
		}
	}
	s.sessionMu.Unlock()

	s.publishRevocation(ctx, revocationMessage{
		Type:   "user_id",
		UserID: userID.String(),
	})

	return userID, nil
}

// ─── Internal helpers ─────────────────────────────────────────────────────────

// CreateSession creates a new session for a user.
func (s *Service) CreateSession(ctx context.Context, userID uuid.UUID) (*Session, error) {
	return s.createSession(ctx, userID)
}

func (s *Service) createSession(ctx context.Context, userID uuid.UUID) (*Session, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	sess, err := createSessionTx(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	return sess, tx.Commit()
}

func createSessionTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID) (*Session, error) {
	rawToken, err := generateToken()
	if err != nil {
		return nil, fmt.Errorf("createSession: generate token: %w", err)
	}

	tokenHash := hashToken(rawToken)
	expiresAt := time.Now().Add(sessionDuration)
	var sess Session
	err = tx.QueryRowContext(ctx, `
		INSERT INTO sessions (user_id, token_hash, expires_at)
		VALUES ($1, $2, $3)
		RETURNING id, user_id, expires_at, created_at
	`, userID, tokenHash, expiresAt).Scan(&sess.ID, &sess.UserID, &sess.ExpiresAt, &sess.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("createSession: insert: %w", err)
	}

	sess.Token = rawToken
	return &sess, nil
}

// generateToken returns a hex-encoded 32-byte random token.
func generateToken() (string, error) {
	b := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// hashToken returns the SHA-256 hex of the raw session token (for DB storage).
func hashToken(rawToken string) string {
	h := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(h[:])
}

// generateOTP returns a 6-digit OTP string and its Argon2id hash.
func generateOTP() (string, string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", "", err
	}
	otp := fmt.Sprintf("%06d", n.Int64())

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}

	hash := argon2.IDKey([]byte(otp), salt, otpArgon2Time, otpArgon2Memory, otpArgon2Threads, otpArgon2KeyLen)
	encoded := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, otpArgon2Memory, otpArgon2Time, otpArgon2Threads,
		hex.EncodeToString(salt), hex.EncodeToString(hash))
	return otp, encoded, nil
}

// verifyOTP checks an OTP against a stored Argon2id hash.
func verifyOTP(otp, storedHash string) bool {
	parts := strings.Split(storedHash, "$")
	if len(parts) < 6 {
		return false
	}
	saltHex := parts[4]
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return false
	}
	computed := argon2.IDKey([]byte(otp), salt, otpArgon2Time, otpArgon2Memory, otpArgon2Threads, otpArgon2KeyLen)
	hashHex := parts[5]
	stored, err := hex.DecodeString(hashHex)
	if err != nil {
		return false
	}
	// Constant-time comparison
	if len(computed) != len(stored) {
		return false
	}
	var diff byte
	for i := range computed {
		diff |= computed[i] ^ stored[i]
	}
	return diff == 0
}

// hashPassword returns an Argon2id hash of the password with a random salt.
func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argon2Memory, argon2Time, argon2Threads,
		hex.EncodeToString(salt), hex.EncodeToString(hash)), nil
}

// verifyPassword checks a plaintext password against a stored Argon2id hash.
func verifyPassword(password, storedHash string) bool {
	parts := strings.Split(storedHash, "$")
	if len(parts) < 6 {
		return false
	}
	salt, err := hex.DecodeString(parts[4])
	if err != nil {
		return false
	}
	computed := argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	stored, err := hex.DecodeString(parts[5])
	if err != nil {
		return false
	}
	if len(computed) != len(stored) {
		return false
	}
	var diff byte
	for i := range computed {
		diff |= computed[i] ^ stored[i]
	}
	return diff == 0
}

// dummyVerifyPassword performs a no-op hash to consume time identical to a real verify.
func dummyVerifyPassword(password string) {
	salt := make([]byte, 16)
	argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
}

// ValidatePassword enforces password strength requirements (min 8 chars, uppercase, lowercase, digit).
func ValidatePassword(p string) error {
	if len(p) < 8 {
		return ErrWeakPassword
	}
	var hasUpper, hasLower, hasDigit bool
	for _, r := range p {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit {
		return ErrWeakPassword
	}
	return nil
}

// ValidateUsername enforces lowercase letters, digits, underscores, hyphens, 3–30 chars.
func ValidateUsername(u string) error {
	u = strings.TrimSpace(u)
	if len(u) < 3 || len(u) > 30 {
		return ErrInvalidUsername
	}
	for i, r := range u {
		if i == 0 && !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return ErrInvalidUsername
		}
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return ErrInvalidUsername
		}
	}
	return nil
}

// ValidateEmail validates email format according to RFC 5322.
func ValidateEmail(e string) error {
	e = strings.TrimSpace(e)
	if len(e) < 5 || len(e) > 254 {
		return ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(e)
	if err != nil || addr.Address != e {
		return ErrInvalidEmail
	}
	parts := strings.Split(addr.Address, "@")
	if len(parts) != 2 || !strings.Contains(parts[1], ".") {
		return ErrInvalidEmail
	}
	return nil
}

// ValidateDisplayName checks display name length (1 to 50 characters).
func ValidateDisplayName(d string) error {
	d = strings.TrimSpace(d)
	if len(d) == 0 || len(d) > 50 {
		return ErrInvalidDisplayName
	}
	return nil
}

// ValidateTagline checks tagline length (max 160 characters).
func ValidateTagline(t string) error {
	if len(t) > 160 {
		return ErrInvalidTagline
	}
	return nil
}

// ValidateBirthday validates that birthday is a valid RFC3339/ISO date (YYYY-MM-DD) between 1900 and today.
func ValidateBirthday(b string) error {
	b = strings.TrimSpace(b)
	if b == "" {
		return nil
	}
	t, err := time.Parse("2006-01-02", b)
	if err != nil {
		return ErrInvalidBirthday
	}
	now := time.Now()
	if t.After(now) || t.Year() < 1900 {
		return ErrInvalidBirthday
	}
	return nil
}

// isUniqueViolation checks whether a PostgreSQL error is a unique constraint violation.
func isUniqueViolation(err error, constraintName string) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "23505") && strings.Contains(msg, constraintName)
}
