// Package email provides transactional email dispatching and a durable,
// persistent PostgreSQL outbox queue for reliable asynchronous delivery.
package email

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// OutboxJob represents a single email delivery task in the database.
type OutboxJob struct {
	ID           uuid.UUID
	UserID       uuid.UUID
	Email        string
	DisplayName  string
	Purpose      string
	EncryptedOTP []byte
	Nonce        []byte
	Status       string
	AttemptCount int
	MaxAttempts  int
	NextRetryAt  time.Time
	LastError    sql.NullString
	CreatedAt    time.Time
	DeliveredAt  sql.NullTime
}

// OutboxService manages enqueuing and processing persistent email delivery jobs.
type OutboxService struct {
	db         *sql.DB
	mailer     *Mailer
	serverKey  []byte
	notifyChan chan struct{}
	stopChan   chan struct{}
	stopOnce   sync.Once
	wg         sync.WaitGroup
	devMode    bool
}

// NewOutboxService initializes the outbox service with a derived encryption key.
// The encryption key guarantees that plaintext OTP codes are NEVER stored in the database.
func NewOutboxService(database *sql.DB, mailer *Mailer, secretSeed string, devMode bool) *OutboxService {
	// Derive 32-byte AES-256 key from server seed
	hash := sha256.Sum256([]byte("VEZA-OUTBOX-CIPHER-v1:" + secretSeed))
	return &OutboxService{
		db:         database,
		mailer:     mailer,
		serverKey:  hash[:],
		notifyChan: make(chan struct{}, 64),
		stopChan:   make(chan struct{}),
		devMode:    devMode,
	}
}

// EncryptOTP encrypts a plaintext OTP code using AES-256-GCM.
func (s *OutboxService) EncryptOTP(otp string) ([]byte, []byte, error) {
	block, err := aes.NewCipher(s.serverKey)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, []byte(otp), nil)
	return ciphertext, nonce, nil
}

// DecryptOTP decrypts an encrypted OTP code using AES-256-GCM.
func (s *OutboxService) DecryptOTP(ciphertext, nonce []byte) (string, error) {
	block, err := aes.NewCipher(s.serverKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("outbox: decrypt otp failed: %w", err)
	}
	return string(plaintext), nil
}

// Enqueue inserts a new email delivery job inside an existing database transaction.
// Guarantees atomic creation alongside user creation or password-reset requests.
func (s *OutboxService) Enqueue(ctx context.Context, tx *sql.Tx, userID uuid.UUID, toEmail, displayName, purpose, otp string) error {
	toEmail = strings.ToLower(strings.TrimSpace(toEmail))
	displayName = strings.TrimSpace(displayName)

	encryptedOTP, nonce, err := s.EncryptOTP(otp)
	if err != nil {
		return fmt.Errorf("outbox: encrypt otp: %w", err)
	}

	// Mark any previously pending queued jobs for this user and purpose as superseded
	// to prevent sending duplicate stale codes
	if _, err := tx.ExecContext(ctx, `
		UPDATE email_outbox
		SET status = 'dead', last_error = 'superseded by newer code'
		WHERE user_id = $1 AND purpose = $2 AND status IN ('queued', 'failed')
	`, userID, purpose); err != nil {
		return fmt.Errorf("outbox: supersede old jobs: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO email_outbox (
			user_id, email, display_name, purpose, encrypted_otp, nonce, status, next_retry_at
		) VALUES ($1, $2, $3, $4, $5, $6, 'queued', now())
	`, userID, toEmail, displayName, purpose, encryptedOTP, nonce)
	if err != nil {
		return fmt.Errorf("outbox: insert job: %w", err)
	}

	return nil
}

// Notify triggers an immediate worker wake-up without blocking the caller.
func (s *OutboxService) Notify() {
	select {
	case s.notifyChan <- struct{}{}:
	default:
	}
}

// StartWorker starts the background email processing worker.
func (s *OutboxService) StartWorker(ctx context.Context) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		log.Println("[OUTBOX] Email queue worker started")

		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		for {
			// Process any pending jobs
			s.processBatch(ctx)

			select {
			case <-ctx.Done():
				log.Println("[OUTBOX] Worker context canceled, shutting down")
				return
			case <-s.stopChan:
				log.Println("[OUTBOX] Worker stopped")
				return
			case <-s.notifyChan:
				// Immediately loop to process new notification
			case <-ticker.C:
				// Scheduled poll
			}
		}
	}()
}

// Stop gracefully signals the worker to finish and waits for in-flight tasks.
func (s *OutboxService) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopChan)
	})
	s.wg.Wait()
}

// processBatch claims and executes pending outbox jobs with concurrency protection.
func (s *OutboxService) processBatch(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-s.stopChan:
			return
		default:
		}

		job, err := s.claimNextJob(ctx)
		if err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				log.Printf("[OUTBOX] Failed to claim job: %v", err)
			}
			return
		}
		if job == nil {
			return
		}

		s.executeJob(ctx, job)
	}
}

// claimNextJob uses FOR UPDATE SKIP LOCKED to race-freely claim one pending job.
func (s *OutboxService) claimNextJob(ctx context.Context) (*OutboxJob, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	var job OutboxJob
	err = tx.QueryRowContext(ctx, `
		SELECT id, user_id, email, display_name, purpose, encrypted_otp, nonce, attempt_count, max_attempts
		FROM email_outbox
		WHERE (status IN ('queued', 'failed') AND next_retry_at <= now())
		   OR (status = 'processing' AND updated_at < now() - INTERVAL '5 minutes')
		ORDER BY created_at ASC
		LIMIT 1
		FOR UPDATE SKIP LOCKED
	`).Scan(
		&job.ID, &job.UserID, &job.Email, &job.DisplayName, &job.Purpose,
		&job.EncryptedOTP, &job.Nonce, &job.AttemptCount, &job.MaxAttempts,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE email_outbox
		SET status = 'processing', attempt_count = attempt_count + 1, updated_at = now()
		WHERE id = $1
	`, job.ID)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	job.AttemptCount++
	return &job, nil
}

// executeJob sends the email via the mailer and updates the job status.
func (s *OutboxService) executeJob(ctx context.Context, job *OutboxJob) {
	otp, err := s.DecryptOTP(job.EncryptedOTP, job.Nonce)
	if err != nil {
		log.Printf("[OUTBOX] Job %s decryption failed: %v", job.ID, err)
		s.markDead(ctx, job.ID, fmt.Sprintf("decryption error: %v", err))
		return
	}

	if s.db != nil {
		var currentStatus string
		if err := s.db.QueryRowContext(ctx, `SELECT status FROM email_outbox WHERE id = $1`, job.ID).Scan(&currentStatus); err == nil {
			if currentStatus == "dead" || currentStatus == "accepted" {
				log.Printf("[OUTBOX] Job %s aborted: already %s (superseded or already delivered)", job.ID, currentStatus)
				return
			}
		}
	}

	if s.mailer == nil || !s.mailer.IsConfigured() {
		if s.devMode {
			log.Printf("[OUTBOX-DEV] Mailer unconfigured, simulating delivery for %s (%s)", job.Email, job.Purpose)
			s.markAccepted(ctx, job.ID)
			return
		}
		s.markDead(ctx, job.ID, "mailer is unconfigured")
		return
	}

	t0 := time.Now()
	sendErr := s.mailer.SendOTPWithTimeout(job.Email, job.DisplayName, otp, job.Purpose, 15*time.Second)
	elapsed := time.Since(t0)

	if sendErr == nil {
		log.Printf("[OUTBOX] Job %s successfully delivered to %s (%s) in %v", job.ID, job.Email, job.Purpose, elapsed)
		s.markAccepted(ctx, job.ID)
		return
	}

	log.Printf("[OUTBOX] Job %s delivery to %s failed after %v: %v", job.ID, job.Email, elapsed, sendErr)
	s.handleFailure(ctx, job, sendErr)
}

func (s *OutboxService) markAccepted(ctx context.Context, jobID uuid.UUID) {
	if s.db == nil {
		return
	}
	updateCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := s.db.ExecContext(updateCtx, `
		UPDATE email_outbox
		SET status = 'accepted', delivered_at = now(), last_error = NULL
		WHERE id = $1 AND status != 'dead'
	`, jobID); err != nil {
		log.Printf("[OUTBOX] Failed to mark job %s accepted: %v", jobID, err)
	}
}

func (s *OutboxService) markDead(ctx context.Context, jobID uuid.UUID, errMsg string) {
	if s.db == nil {
		return
	}
	updateCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := s.db.ExecContext(updateCtx, `
		UPDATE email_outbox
		SET status = 'dead', last_error = $2
		WHERE id = $1
	`, jobID, errMsg); err != nil {
		log.Printf("[OUTBOX] Failed to mark job %s dead: %v", jobID, err)
	}
}

func (s *OutboxService) handleFailure(ctx context.Context, job *OutboxJob, sendErr error) {
	errStr := sendErr.Error()

	// Check for permanent errors (RFC 550, 551, 553, 554, invalid mailbox syntax)
	isPermanent := strings.Contains(errStr, "550") ||
		strings.Contains(errStr, "551") ||
		strings.Contains(errStr, "553") ||
		strings.Contains(errStr, "554") ||
		strings.Contains(errStr, "does not exist") ||
		strings.Contains(errStr, "invalid address")

	if isPermanent || job.AttemptCount >= job.MaxAttempts {
		s.markDead(ctx, job.ID, fmt.Sprintf("permanent failure or max attempts reached: %v", sendErr))
		return
	}

	// Controlled exponential backoff capped at 1 hour: 5s * 3^(attempt-1)
	attemptIdx := job.AttemptCount - 1
	if attemptIdx < 0 {
		attemptIdx = 0
	} else if attemptIdx > 10 {
		attemptIdx = 10
	}
	backoffDur := time.Duration(5*math.Pow(3, float64(attemptIdx))) * time.Second
	if backoffDur > time.Hour {
		backoffDur = time.Hour
	}
	nextRetry := time.Now().Add(backoffDur)

	if s.db == nil {
		return
	}
	updateCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := s.db.ExecContext(updateCtx, `
		UPDATE email_outbox
		SET status = 'failed', next_retry_at = $2, last_error = $3
		WHERE id = $1 AND status != 'dead'
	`, job.ID, nextRetry, errStr); err != nil {
		log.Printf("[OUTBOX] Failed to schedule retry for job %s: %v", job.ID, err)
	}
}

// ─── Network-Optimized SMTP Sender with Dial & Read/Write Timeouts ────────────

func (m *Mailer) SendOTPWithTimeout(toEmail, toName, otp, purpose string, timeout time.Duration) error {
	subjectMap := map[string]string{
		"registration":   "Verify your VEZA account",
		"password_reset": "Reset your VEZA password",
	}
	subject, ok := subjectMap[purpose]
	if !ok {
		subject = "Your VEZA verification code"
	}

	body, err := renderOTPEmail(toName, otp, purpose)
	if err != nil {
		return fmt.Errorf("email: render: %w", err)
	}

	pwd := m.password
	if strings.Contains(m.host, "gmail") {
		pwd = strings.ReplaceAll(pwd, " ", "")
	}
	auth := smtp.PlainAuth("", m.user, pwd, m.host)
	msg := buildMIMEMessage(m.from, toEmail, subject, body)
	addr := fmt.Sprintf("%s:%d", m.host, m.port)

	return dialAndSendSMTP(addr, m.host, auth, m.from, []string{toEmail}, msg, timeout)
}

func dialAndSendSMTP(addr, host string, auth smtp.Auth, from string, to []string, msg []byte, timeout time.Duration) error {
	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	var err error
	if strings.HasSuffix(addr, ":465") {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial timeout: %w", err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout * 2))

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("smtp client error: %w", err)
	}
	defer client.Close()

	if ok, _ := client.Extension("STARTTLS"); ok {
		tlsConfig := &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("smtp starttls error: %w", err)
		}
	}

	if auth != nil {
		if ok, _ := client.Extension("AUTH"); ok {
			if err := client.Auth(auth); err != nil {
				return fmt.Errorf("smtp auth error: %w", err)
			}
		}
	}

	if err := client.Mail(from); err != nil {
		return fmt.Errorf("smtp mail error: %w", err)
	}
	for _, recipient := range to {
		if err := client.Rcpt(recipient); err != nil {
			return fmt.Errorf("smtp rcpt error: %w", err)
		}
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data error: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("smtp write error: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp close error: %w", err)
	}

	return client.Quit()
}
