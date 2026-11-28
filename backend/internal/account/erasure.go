// Package account implements L-06 Account Erasure & Data Retention orchestration for VEZA.
//
// Design principles:
//   - Immediate synchronous security revocation (sessions, OTPs, WebSockets, caches)
//   - Staged asynchronous personal data erasure with durable outbox & crash-recovery leases
//   - Tombstoning of users row to preserve shared 1:1 and group conversation integrity
//   - Strict integration with M-13 reference counting so shared files are never prematurely deleted
//   - Non-PII operational audit logging
package account

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/messaging"
)

var (
	ErrInvalidConfirmation = errors.New("explicit confirmation 'DELETE' is required")
	ErrAlreadyDeleting     = errors.New("account deletion is already in progress")
)

// DeletionOperation represents the status of an account deletion request.
type DeletionOperation struct {
	OperationID uuid.UUID `json:"operation_id"`
	Status      string    `json:"status"`
	Message     string    `json:"message"`
}

// DeletionJob represents a durable record in account_deletion_jobs.
type DeletionJob struct {
	ID           uuid.UUID
	UserID       uuid.UUID
	AttemptCount int
	MaxAttempts  int
}

// Service coordinates immediate account revocation and durable erasure job scheduling.
type Service struct {
	db      *db.DB
	authSvc *auth.Service
	hub     *messaging.Hub
}

// NewService creates an account.Service.
func NewService(database *db.DB, authSvc *auth.Service, hub *messaging.Hub) *Service {
	return &Service{
		db:      database,
		authSvc: authSvc,
		hub:     hub,
	}
}

func hashUserID(userID uuid.UUID) string {
	sum := sha256.Sum256([]byte(userID.String()))
	return hex.EncodeToString(sum[:])
}

// RequestDeletion authenticates the user's password and confirmation, immediately revokes
// all active sessions/tokens/WebSockets, and schedules durable asynchronous data erasure.
// Idempotent: repeated calls for an already-deleting account return the existing operation.
func (s *Service) RequestDeletion(ctx context.Context, userID uuid.UUID, password, confirmation string) (*DeletionOperation, error) {
	if strings.TrimSpace(confirmation) != "DELETE" {
		return nil, ErrInvalidConfirmation
	}
	if s.db == nil || s.authSvc == nil {
		return nil, errors.New("account service not configured")
	}

	// Re-authentication check before irreversible deletion
	if err := s.authSvc.VerifyUserPassword(ctx, userID, password); err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("account.RequestDeletion: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var currentStatus string
	err = tx.QueryRowContext(ctx, `
		SELECT COALESCE(account_status, 'active')
		FROM users
		WHERE id = $1
		FOR UPDATE
	`, userID).Scan(&currentStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, auth.ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("account.RequestDeletion: lock user: %w", err)
	}

	// Idempotent handling if deletion was already requested
	if currentStatus != "active" {
		var existingOpID uuid.UUID
		_ = tx.QueryRowContext(ctx, `SELECT id FROM account_deletion_jobs WHERE user_id = $1`, userID).Scan(&existingOpID)
		_ = tx.Commit()
		return &DeletionOperation{
			OperationID: existingOpID,
			Status:      currentStatus,
			Message:     "Account deletion has already been scheduled.",
		}, nil
	}

	// 1. Mark account deletion_requested
	_, err = tx.ExecContext(ctx, `
		UPDATE users
		SET account_status = 'deletion_requested',
		    deletion_requested_at = now(),
		    updated_at = now()
		WHERE id = $1
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("account.RequestDeletion: update user status: %w", err)
	}

	// 2. Immediately revoke all sessions and clear pending OTPs/outbox
	_, err = tx.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE user_id = $1 AND revoked_at IS NULL
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("account.RequestDeletion: revoke sessions: %w", err)
	}

	_, _ = tx.ExecContext(ctx, `DELETE FROM email_verifications WHERE user_id = $1`, userID)
	_, _ = tx.ExecContext(ctx, `DELETE FROM email_outbox WHERE user_id = $1`, userID)

	// 3. Enqueue durable deletion job
	var opID uuid.UUID
	err = tx.QueryRowContext(ctx, `
		INSERT INTO account_deletion_jobs (user_id, status, attempt_count, max_attempts, next_retry_at)
		VALUES ($1, 'pending', 0, 5, now())
		ON CONFLICT (user_id) DO UPDATE SET user_id = EXCLUDED.user_id
		RETURNING id
	`, userID).Scan(&opID)
	if err != nil {
		return nil, fmt.Errorf("account.RequestDeletion: enqueue job: %w", err)
	}

	// 4. Record non-PII audit event
	_, _ = tx.ExecContext(ctx, `
		INSERT INTO account_deletion_audit (operation_id, user_id_hash, event, details)
		VALUES ($1, $2, 'requested', 'sessions revoked; erasure scheduled')
	`, opID, hashUserID(userID))

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("account.RequestDeletion: commit: %w", err)
	}

	// 5. Synchronous in-memory cache eviction, cross-instance NOTIFY, and WebSocket disconnect
	_ = s.authSvc.RevokeAllUserSessions(ctx, userID)
	if s.hub != nil {
		s.hub.DisconnectUser(userID)
	}

	return &DeletionOperation{
		OperationID: opID,
		Status:      "deletion_requested",
		Message:     "Account deletion accepted. Active sessions have been revoked and data erasure is queued.",
	}, nil
}

// ErasureWorker executes asynchronous account erasure jobs with atomic claiming,
// crash-recovery leases, exponential backoff, and M-13 attachment reference safety.
type ErasureWorker struct {
	db      *db.DB
	hub     *messaging.Hub
	msgSvc  *messaging.Service
	stopCh  chan struct{}
	wg      sync.WaitGroup
	started bool
	mu      sync.Mutex
}

// NewErasureWorker creates a background worker for account_deletion_jobs.
func NewErasureWorker(database *db.DB, hub *messaging.Hub, msgSvc *messaging.Service) *ErasureWorker {
	return &ErasureWorker{
		db:     database,
		hub:    hub,
		msgSvc: msgSvc,
		stopCh: make(chan struct{}),
	}
}

// Start launches the periodic erasure polling loop.
func (w *ErasureWorker) Start(interval time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.started || w.db == nil {
		return
	}
	w.started = true
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-w.stopCh:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				_, _ = w.ProcessPendingJobs(ctx)
				cancel()
			}
		}
	}()
}

// Stop gracefully shuts down the worker.
func (w *ErasureWorker) Stop() {
	w.mu.Lock()
	if !w.started {
		w.mu.Unlock()
		return
	}
	close(w.stopCh)
	w.started = false
	w.mu.Unlock()
	w.wg.Wait()
}

type postCommitGroupEvent struct {
	convID    uuid.UUID
	eventType messaging.EventType
	payload   map[string]any
}

// ProcessPendingJobs atomically claims and processes pending or lease-expired account deletion jobs.
func (w *ErasureWorker) ProcessPendingJobs(ctx context.Context) (int, error) {
	if w.db == nil {
		return 0, nil
	}

	rows, err := w.db.QueryContext(ctx, `
		UPDATE account_deletion_jobs
		SET status = 'in_progress',
		    locked_until = now() + interval '5 minutes'
		WHERE id IN (
			SELECT id FROM account_deletion_jobs
			WHERE (status = 'pending' AND next_retry_at <= now())
			   OR (status = 'in_progress' AND locked_until IS NOT NULL AND locked_until < now())
			ORDER BY created_at ASC
			LIMIT 10
			FOR UPDATE SKIP LOCKED
		)
		RETURNING id, user_id, attempt_count, max_attempts
	`)
	if err != nil {
		return 0, fmt.Errorf("erasure worker: claim jobs: %w", err)
	}

	var jobs []DeletionJob
	for rows.Next() {
		var j DeletionJob
		if err := rows.Scan(&j.ID, &j.UserID, &j.AttemptCount, &j.MaxAttempts); err == nil {
			jobs = append(jobs, j)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	processed := 0
	for _, job := range jobs {
		if err := w.executeJob(ctx, job); err != nil {
			w.handleJobFailure(ctx, job, err)
			continue
		}
		processed++
	}

	return processed, nil
}

func (w *ErasureWorker) handleJobFailure(ctx context.Context, job DeletionJob, execErr error) {
	nextAttempt := job.AttemptCount + 1
	backoffSec := int(math.Pow(2, float64(nextAttempt)))
	if backoffSec > 300 {
		backoffSec = 300
	}
	nextRetry := time.Now().Add(time.Duration(backoffSec) * time.Second)
	errMsg := execErr.Error()
	if len(errMsg) > 500 {
		errMsg = errMsg[:500]
	}

	if nextAttempt >= job.MaxAttempts {
		_, _ = w.db.ExecContext(ctx, `
			UPDATE account_deletion_jobs
			SET status = 'failed', attempt_count = $1, last_error = $2, locked_until = NULL
			WHERE id = $3
		`, nextAttempt, errMsg, job.ID)
		_, _ = w.db.ExecContext(ctx, `
			UPDATE users SET account_status = 'deletion_failed', updated_at = now()
			WHERE id = $1
		`, job.UserID)
		_, _ = w.db.ExecContext(ctx, `
			INSERT INTO account_deletion_audit (operation_id, user_id_hash, event, details)
			VALUES ($1, $2, 'erasure_failed', $3)
		`, job.ID, hashUserID(job.UserID), errMsg)
		log.Printf("erasure worker: job %s reached max attempts (%d): %v", job.ID, job.MaxAttempts, execErr)
		return
	}

	_, _ = w.db.ExecContext(ctx, `
		UPDATE account_deletion_jobs
		SET status = 'pending', attempt_count = $1, last_error = $2, next_retry_at = $3, locked_until = NULL
		WHERE id = $4
	`, nextAttempt, errMsg, nextRetry, job.ID)
}

func (w *ErasureWorker) executeJob(ctx context.Context, job DeletionJob) error {
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var (
		email         string
		avatarFileID  *uuid.UUID
		accountStatus string
	)
	err = tx.QueryRowContext(ctx, `
		SELECT email, avatar_file_id, COALESCE(account_status, 'active')
		FROM users
		WHERE id = $1
		FOR UPDATE
	`, job.UserID).Scan(&email, &avatarFileID, &accountStatus)
	if errors.Is(err, sql.ErrNoRows) {
		_, _ = tx.ExecContext(ctx, `
			UPDATE account_deletion_jobs
			SET status = 'completed', completed_at = now(), locked_until = NULL
			WHERE id = $1
		`, job.ID)
		return tx.Commit()
	}
	if err != nil {
		return fmt.Errorf("lock user: %w", err)
	}

	if accountStatus == "deletion_completed" {
		_, _ = tx.ExecContext(ctx, `
			UPDATE account_deletion_jobs
			SET status = 'completed', completed_at = now(), locked_until = NULL
			WHERE id = $1
		`, job.ID)
		return tx.Commit()
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE users SET account_status = 'deletion_processing', updated_at = now()
		WHERE id = $1
	`, job.UserID)
	if err != nil {
		return fmt.Errorf("set deletion_processing: %w", err)
	}

	// 1. Clear account-based login rate limits using pre-anonymization email
	if email != "" && !strings.HasSuffix(email, "@deleted.veza.invalid") {
		_, _ = tx.ExecContext(ctx, `DELETE FROM login_attempts WHERE account_key = $1`, auth.AccountKey(email))
	}

	// 2. Handle group memberships & ownership transfers
	var invalidatedConvs []uuid.UUID
	var pendingEvents []postCommitGroupEvent

	type groupMem struct {
		convID uuid.UUID
		role   string
	}
	var groups []groupMem
	gRows, err := tx.QueryContext(ctx, `
		SELECT conversation_id, role
		FROM conversation_participants
		WHERE user_id = $1
		ORDER BY conversation_id ASC
	`, job.UserID)
	if err != nil {
		return fmt.Errorf("query group memberships: %w", err)
	}
	for gRows.Next() {
		var gm groupMem
		if err := gRows.Scan(&gm.convID, &gm.role); err == nil {
			groups = append(groups, gm)
		}
	}
	gRows.Close()
	if err := gRows.Err(); err != nil {
		return err
	}

	// Collect all cleanup candidate files and conversations pending deletion across steps 2-5
	// so ALL file locks are acquired in one globally ascending UUID order BEFORE any
	// DELETE FROM conversations triggers FK ON DELETE SET NULL updates on files.conversation_id.
	cleanupCandidates := make(map[uuid.UUID]string)
	var pendingDeleteConvs []uuid.UUID

	for _, gm := range groups {
		invalidatedConvs = append(invalidatedConvs, gm.convID)
		if gm.role == "owner" {
			var successorID uuid.UUID
			err := tx.QueryRowContext(ctx, `
				SELECT user_id FROM conversation_participants
				WHERE conversation_id = $1 AND user_id <> $2
				ORDER BY CASE role WHEN 'admin' THEN 1 ELSE 2 END, joined_at ASC, user_id ASC
				LIMIT 1
			`, gm.convID, job.UserID).Scan(&successorID)
			if err == nil {
				if _, err := tx.ExecContext(ctx, `
					UPDATE conversation_participants SET role = 'owner'
					WHERE conversation_id = $1 AND user_id = $2
				`, gm.convID, successorID); err != nil {
					return fmt.Errorf("promote group successor: %w", err)
				}
				if _, err := tx.ExecContext(ctx, `
					UPDATE conversations SET creator_id = $1 WHERE id = $2
				`, successorID, gm.convID); err != nil {
					return fmt.Errorf("update group creator: %w", err)
				}
				if _, err := tx.ExecContext(ctx, `
					DELETE FROM conversation_participants
					WHERE conversation_id = $1 AND user_id = $2
				`, gm.convID, job.UserID); err != nil {
					return fmt.Errorf("remove group owner: %w", err)
				}
				pendingEvents = append(pendingEvents,
					postCommitGroupEvent{
						convID:    gm.convID,
						eventType: messaging.EventGroupRoleUpdated,
						payload: map[string]any{
							"conversation_id": gm.convID,
							"user_id":         successorID,
							"role":            "owner",
						},
					},
					postCommitGroupEvent{
						convID:    gm.convID,
						eventType: messaging.EventGroupMemberLeft,
						payload: map[string]any{
							"conversation_id": gm.convID,
							"user_id":         job.UserID,
						},
					},
				)
			} else if errors.Is(err, sql.ErrNoRows) {
				// No eligible successor: lock & stage empty group for deletion after global file locks.
				if err := w.prepareConversationForDeletionTx(ctx, tx, gm.convID, cleanupCandidates); err != nil {
					return fmt.Errorf("prepare delete empty group %s: %w", gm.convID, err)
				}
				pendingDeleteConvs = append(pendingDeleteConvs, gm.convID)
			} else {
				return fmt.Errorf("find group successor: %w", err)
			}
		} else {
			if _, err := tx.ExecContext(ctx, `
				DELETE FROM conversation_participants
				WHERE conversation_id = $1 AND user_id = $2
			`, gm.convID, job.UserID); err != nil {
				return fmt.Errorf("remove group member: %w", err)
			}
			pendingEvents = append(pendingEvents, postCommitGroupEvent{
				convID:    gm.convID,
				eventType: messaging.EventGroupMemberLeft,
				payload: map[string]any{
					"conversation_id": gm.convID,
					"user_id":         job.UserID,
				},
			})
		}
	}

	// 3. Handle 1:1 conversations: preserve surviving user's history,
	//    or stage conversation for deletion if the other participant is already deletion_completed,
	//    and collect attachments where all participants have deleted the message.
	type dmConv struct {
		convID      uuid.UUID
		otherStatus string
	}
	var dms []dmConv
	dmRows, err := tx.QueryContext(ctx, `
		SELECT c.id,
		       COALESCE(u_other.account_status, 'active')
		FROM conversations c
		JOIN users u_other ON u_other.id = CASE WHEN c.participant_a = $1 THEN c.participant_b ELSE c.participant_a END
		WHERE c.is_group = FALSE AND (c.participant_a = $1 OR c.participant_b = $1)
		ORDER BY c.id ASC
	`, job.UserID)
	if err != nil {
		return fmt.Errorf("query 1:1 conversations: %w", err)
	}
	for dmRows.Next() {
		var d dmConv
		if err := dmRows.Scan(&d.convID, &d.otherStatus); err != nil {
			dmRows.Close()
			return err
		}
		dms = append(dms, d)
	}
	dmRows.Close()
	if err := dmRows.Err(); err != nil {
		return err
	}

	for _, dm := range dms {
		if dm.otherStatus == "deletion_completed" {
			if err := w.prepareConversationForDeletionTx(ctx, tx, dm.convID, cleanupCandidates); err != nil {
				return fmt.Errorf("prepare delete mutual-deleted 1:1 conv %s: %w", dm.convID, err)
			}
			pendingDeleteConvs = append(pendingDeleteConvs, dm.convID)
		} else {
			// Lock messages in deterministic ID order to serialize with concurrent DeleteMessage(..., "me")
			if _, err := tx.ExecContext(ctx, `
				SELECT id FROM messages WHERE conversation_id = $1 ORDER BY id ASC FOR UPDATE
			`, dm.convID); err != nil {
				return fmt.Errorf("lock 1:1 messages: %w", err)
			}

			// Mark all messages in this 1:1 conversation as deleted for the departing user
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO deleted_messages_for_user (user_id, message_id)
				SELECT $1, id FROM messages WHERE conversation_id = $2
				ON CONFLICT (user_id, message_id) DO NOTHING
			`, job.UserID, dm.convID); err != nil {
				return fmt.Errorf("mark 1:1 messages deleted for departing user: %w", err)
			}

			// Collect attachments belonging to messages now deleted by BOTH participants
			cRows, qErr := tx.QueryContext(ctx, `
				SELECT DISTINCT ma.file_id, COALESCE(f.drive_file_id, '')
				FROM message_attachments ma
				JOIN messages m ON m.id = ma.message_id
				JOIN conversations c ON c.id = m.conversation_id
				LEFT JOIN files f ON f.id = ma.file_id
				WHERE m.conversation_id = $1
				  AND EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = m.id AND d.user_id = c.participant_a)
				  AND EXISTS (SELECT 1 FROM deleted_messages_for_user d WHERE d.message_id = m.id AND d.user_id = c.participant_b)
			`, dm.convID)
			if qErr != nil && !strings.Contains(qErr.Error(), "does not exist") {
				return fmt.Errorf("query 1:1 candidate attachments: %w", qErr)
			}
			if qErr == nil {
				for cRows.Next() {
					var fID uuid.UUID
					var dfID string
					if err := cRows.Scan(&fID, &dfID); err != nil {
						cRows.Close()
						return err
					}
					cleanupCandidates[fID] = dfID
				}
				if err := cRows.Err(); err != nil {
					cRows.Close()
					return err
				}
				cRows.Close()
			}
		}
	}

	// 4. Unlink personal avatar and include it in unified cleanup candidates
	if avatarFileID != nil && *avatarFileID != uuid.Nil {
		_, _ = tx.ExecContext(ctx, `UPDATE users SET avatar_file_id = NULL WHERE id = $1`, job.UserID)
		var dfID sql.NullString
		_ = tx.QueryRowContext(ctx, `SELECT drive_file_id FROM files WHERE id = $1`, *avatarFileID).Scan(&dfID)
		cleanupCandidates[*avatarFileID] = dfID.String
	}

	// 5. Include any remaining user-owned active files in unified cleanup candidates
	fRows, err := tx.QueryContext(ctx, `
		SELECT id, COALESCE(drive_file_id, '')
		FROM files
		WHERE owner_id = $1 AND COALESCE(status, 'active') = 'active'
	`, job.UserID)
	if err != nil && !strings.Contains(err.Error(), "does not exist") {
		return fmt.Errorf("query owned files: %w", err)
	}
	if err == nil {
		for fRows.Next() {
			var fID uuid.UUID
			var dfID string
			if err := fRows.Scan(&fID, &dfID); err != nil {
				fRows.Close()
				return err
			}
			if _, exists := cleanupCandidates[fID]; !exists {
				cleanupCandidates[fID] = dfID
			}
		}
		if err := fRows.Err(); err != nil {
			fRows.Close()
			return err
		}
		fRows.Close()
	}

	// 5b. Acquire ALL file-row FOR UPDATE locks in one globally deterministic ascending UUID order
	// BEFORE deleting staged conversations (preventing FK ON DELETE SET NULL from locking files out of order).
	candidateIDs := make([]uuid.UUID, 0, len(cleanupCandidates))
	for fID := range cleanupCandidates {
		candidateIDs = append(candidateIDs, fID)
	}
	sort.Slice(candidateIDs, func(i, j int) bool { return candidateIDs[i].String() < candidateIDs[j].String() })
	for _, fID := range candidateIDs {
		if err := files.LockFileForUpdate(ctx, tx, fID); err != nil {
			return err
		}
	}

	// 5c. Delete staged empty/mutual-deleted conversations now that all affected rows are locked.
	sort.Slice(pendingDeleteConvs, func(i, j int) bool { return pendingDeleteConvs[i].String() < pendingDeleteConvs[j].String() })
	for _, convID := range pendingDeleteConvs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM conversations WHERE id = $1`, convID); err != nil {
			return fmt.Errorf("delete staged conversation %s: %w", convID, err)
		}
	}

	// 5d. Verify remaining active references and queue storage cleanup in deterministic order.
	for _, fID := range candidateIDs {
		dfID := cleanupCandidates[fID]
		hasRefs, rErr := files.HasActiveFileReferences(ctx, tx, fID)
		if rErr != nil {
			return rErr
		}
		if !hasRefs {
			if dfID == "" {
				var qdf sql.NullString
				_ = tx.QueryRowContext(ctx, `SELECT drive_file_id FROM files WHERE id = $1`, fID).Scan(&qdf)
				dfID = qdf.String
			}
			if err := files.QueueStorageCleanup(ctx, tx, fID, dfID); err != nil {
				return err
			}
		}
	}

	// 6. Erase personal authentication, cryptographic, preference, and social records
	deleteQueries := []string{
		`DELETE FROM sessions WHERE user_id = $1`,
		`DELETE FROM email_verifications WHERE user_id = $1`,
		`DELETE FROM email_outbox WHERE user_id = $1`,
		`DELETE FROM user_keys WHERE user_id = $1`,
		`DELETE FROM one_time_prekeys WHERE user_id = $1`,
		`DELETE FROM user_key_vaults WHERE user_id = $1`,
		`DELETE FROM user_settings WHERE user_id = $1`,
		`DELETE FROM blocked_users WHERE blocker_id = $1 OR blocked_id = $1`,
		`DELETE FROM hidden_recommendations WHERE user_id = $1 OR target_user_id = $1`,
		`DELETE FROM user_reports WHERE reporter_id = $1`,
		`DELETE FROM user_conversation_states WHERE user_id = $1`,
		`DELETE FROM user_chat_folders WHERE user_id = $1`,
		`DELETE FROM message_reactions WHERE user_id = $1`,
		`DELETE FROM user_storage_mappings WHERE user_id = $1`,
	}
	for _, q := range deleteQueries {
		if _, err := tx.ExecContext(ctx, q, job.UserID); err != nil {
			if !strings.Contains(err.Error(), "does not exist") {
				return fmt.Errorf("erase personal table (%s): %w", q, err)
			}
		}
	}

	// 7. Anonymize / tombstone users row so shared conversations & messages remain structurally intact
	shortHex := strings.ReplaceAll(job.UserID.String(), "-", "")[:12]
	anonEmail := fmt.Sprintf("deleted+%s@deleted.veza.invalid", job.UserID.String())
	anonUsername := fmt.Sprintf("deleted_%s", shortHex)

	_, err = tx.ExecContext(ctx, `
		UPDATE users
		SET email = $2,
		    username = $3,
		    display_name = 'Deleted Account',
		    tagline = '',
		    birthday = '',
		    interests = '',
		    password_hash = '!deleted!',
		    avatar_file_id = NULL,
		    is_verified = FALSE,
		    is_discoverable = FALSE,
		    account_status = 'deletion_completed',
		    updated_at = now()
		WHERE id = $1
	`, job.UserID, anonEmail, anonUsername)
	if err != nil {
		return fmt.Errorf("anonymize user row: %w", err)
	}

	// 8. Complete job and write non-PII audit entry
	_, err = tx.ExecContext(ctx, `
		UPDATE account_deletion_jobs
		SET status = 'completed',
		    completed_at = now(),
		    locked_until = NULL,
		    last_error = NULL
		WHERE id = $1
	`, job.ID)
	if err != nil {
		return fmt.Errorf("complete deletion job: %w", err)
	}

	_, _ = tx.ExecContext(ctx, `
		INSERT INTO account_deletion_audit (operation_id, user_id_hash, event, details)
		VALUES ($1, $2, 'erasure_completed', 'personal data erased; shared references preserved')
	`, job.ID, hashUserID(job.UserID))

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit erasure tx: %w", err)
	}

	// 9. Post-commit Hub cache invalidation and group realtime broadcasts
	if w.hub != nil {
		for _, convID := range invalidatedConvs {
			w.hub.InvalidateParticipantCache(convID)
		}
		if w.msgSvc != nil {
			for _, ev := range pendingEvents {
				parts, _ := w.msgSvc.GetConversationParticipants(ctx, ev.convID)
				if len(parts) > 0 {
					w.hub.SendToUsers(parts, messaging.Event{
						Type:    ev.eventType,
						Payload: ev.payload,
					})
				}
			}
		}
	}

	return nil
}

func (w *ErasureWorker) prepareConversationForDeletionTx(ctx context.Context, tx *sql.Tx, convID uuid.UUID, candidates map[uuid.UUID]string) error {
	var dummy int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM conversations WHERE id = $1 FOR UPDATE`, convID).Scan(&dummy); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("lock conversation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT id FROM messages WHERE conversation_id = $1 ORDER BY id ASC FOR UPDATE`, convID); err != nil {
		return fmt.Errorf("lock conversation messages: %w", err)
	}

	rows, qErr := tx.QueryContext(ctx, `
		SELECT ma.file_id, COALESCE(f.drive_file_id, '')
		FROM message_attachments ma
		JOIN messages m ON ma.message_id = m.id
		LEFT JOIN files f ON f.id = ma.file_id
		WHERE m.conversation_id = $1
		UNION
		SELECT id, COALESCE(drive_file_id, '')
		FROM files
		WHERE conversation_id = $1
	`, convID)
	if qErr != nil && !strings.Contains(qErr.Error(), "does not exist") {
		return qErr
	}
	if qErr == nil {
		for rows.Next() {
			var fID uuid.UUID
			var dfID string
			if err := rows.Scan(&fID, &dfID); err != nil {
				rows.Close()
				return err
			}
			candidates[fID] = dfID
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
	}

	var convAvatar *uuid.UUID
	_ = tx.QueryRowContext(ctx, `SELECT avatar_file_id FROM conversations WHERE id = $1`, convID).Scan(&convAvatar)
	if convAvatar != nil && *convAvatar != uuid.Nil {
		var dfID sql.NullString
		_ = tx.QueryRowContext(ctx, `SELECT drive_file_id FROM files WHERE id = $1`, *convAvatar).Scan(&dfID)
		candidates[*convAvatar] = dfID.String
	}

	return nil
}
