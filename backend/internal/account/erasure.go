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

	// 2. Immediately revoke all sessions, enqueue cross-replica notification inside tx, and clear pending OTPs/outbox
	if err := s.authSvc.RevokeAllUserSessionsTx(ctx, tx, userID); err != nil {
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

	// 5. Synchronous in-memory cache eviction and WebSocket disconnect strictly after commit
	s.authSvc.EvictLocalUserSessions(userID)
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
		    attempt_count = attempt_count + 1,
		    locked_until = now() + interval '5 minutes'
		WHERE id IN (
			SELECT id FROM account_deletion_jobs
			WHERE ((status = 'pending' AND next_retry_at <= now())
			   OR (status = 'in_progress' AND locked_until IS NOT NULL AND locked_until < now()))
			  AND attempt_count < max_attempts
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
	attempt := job.AttemptCount
	if attempt <= 0 {
		attempt = 1
	}
	backoffSec := int(math.Pow(2, float64(attempt)))
	if backoffSec > 300 {
		backoffSec = 300
	}
	nextRetry := time.Now().Add(time.Duration(backoffSec) * time.Second)
	errMsg := execErr.Error()
	if len(errMsg) > 500 {
		errMsg = errMsg[:500]
	}

	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	if attempt >= job.MaxAttempts {
		if _, err := w.db.ExecContext(dbCtx, `
			UPDATE account_deletion_jobs
			SET status = 'failed', attempt_count = $1, last_error = $2, locked_until = NULL
			WHERE id = $3
		`, attempt, errMsg, job.ID); err != nil {
			log.Printf("erasure worker: mark failed job %s: %v", job.ID, err)
		}
		if _, err := w.db.ExecContext(dbCtx, `
			UPDATE users SET account_status = 'deletion_failed', updated_at = now()
			WHERE id = $1
		`, job.UserID); err != nil {
			log.Printf("erasure worker: mark user %s deletion_failed: %v", job.UserID, err)
		}
		if _, err := w.db.ExecContext(dbCtx, `
			INSERT INTO account_deletion_audit (operation_id, user_id_hash, event, details)
			VALUES ($1, $2, 'erasure_failed', $3)
		`, job.ID, hashUserID(job.UserID), errMsg); err != nil {
			log.Printf("erasure worker: audit failure for job %s: %v", job.ID, err)
		}
		log.Printf("erasure worker: job %s reached max attempts (%d): %v", job.ID, job.MaxAttempts, execErr)
		return
	}

	if _, err := w.db.ExecContext(dbCtx, `
		UPDATE account_deletion_jobs
		SET status = 'pending', attempt_count = $1, last_error = $2, next_retry_at = $3, locked_until = NULL
		WHERE id = $4
	`, attempt, errMsg, nextRetry, job.ID); err != nil {
		log.Printf("erasure worker: schedule retry for job %s: %v", job.ID, err)
	}
}

type lockedGroupParticipant struct {
	userID        uuid.UUID
	role          string
	joinedAt      time.Time
	accountStatus string
}

func pickGroupSuccessor(participants []lockedGroupParticipant, departingUserID uuid.UUID) (uuid.UUID, bool) {
	var best lockedGroupParticipant
	found := false
	for _, p := range participants {
		if p.userID == departingUserID {
			continue
		}
		if p.accountStatus != "" && p.accountStatus != "active" {
			continue
		}
		if !found {
			best = p
			found = true
			continue
		}
		pRank := 2
		if p.role == "admin" {
			pRank = 1
		}
		bestRank := 2
		if best.role == "admin" {
			bestRank = 1
		}
		if pRank < bestRank ||
			(pRank == bestRank && p.joinedAt.Before(best.joinedAt)) ||
			(pRank == bestRank && p.joinedAt.Equal(best.joinedAt) && p.userID.String() < best.userID.String()) {
			best = p
		}
	}
	return best.userID, found
}

func (w *ErasureWorker) executeJob(ctx context.Context, job DeletionJob) error {
	var postCommitConvs []uuid.UUID
	var postCommitEvents []postCommitGroupEvent

	if err := files.RunInTx(ctx, w.db, func(tx *sql.Tx) error {
		var (
			email          string
			oldUsername    string
			oldDisplayName string
			avatarFileID   *uuid.UUID
			accountStatus  string
		)
		err := tx.QueryRowContext(ctx, `
			SELECT email, COALESCE(username, ''), COALESCE(display_name, ''), avatar_file_id, COALESCE(account_status, 'active')
			FROM users
			WHERE id = $1
			FOR UPDATE
		`, job.UserID).Scan(&email, &oldUsername, &oldDisplayName, &avatarFileID, &accountStatus)
		if errors.Is(err, sql.ErrNoRows) || accountStatus == "deletion_completed" {
			_, _ = tx.ExecContext(ctx, `
				UPDATE account_deletion_jobs
				SET status = 'completed', completed_at = now(), locked_until = NULL
				WHERE id = $1
			`, job.ID)
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock user: %w", err)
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

		// 2. Handle group memberships & ownership transfers following global lock order:
		//    conversations(FOR UPDATE) -> conversation_participants(ORDER BY user_id ASC FOR UPDATE) -> messages -> files.
		var invalidatedConvs []uuid.UUID
		var pendingEvents []postCommitGroupEvent

		var groupConvIDs []uuid.UUID
		gRows, err := tx.QueryContext(ctx, `
			SELECT DISTINCT conversation_id
			FROM conversation_participants
			WHERE user_id = $1
			ORDER BY conversation_id ASC
		`, job.UserID)
		if err != nil {
			return fmt.Errorf("query group memberships: %w", err)
		}
		for gRows.Next() {
			var cid uuid.UUID
			if err := gRows.Scan(&cid); err != nil {
				gRows.Close()
				return fmt.Errorf("scan group membership: %w", err)
			}
			groupConvIDs = append(groupConvIDs, cid)
		}
		gRows.Close()
		if err := gRows.Err(); err != nil {
			return err
		}

		scrubForwardedAttributionTx := func(convID uuid.UUID, lockMessages bool) error {
			if oldUsername == "" && oldDisplayName == "" {
				return nil
			}
			if lockMessages {
				if _, err := tx.ExecContext(ctx, `
					SELECT id FROM messages WHERE conversation_id = $1 ORDER BY id ASC FOR UPDATE
				`, convID); err != nil {
					return fmt.Errorf("lock messages to scrub forwarded attribution: %w", err)
				}
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE messages
				SET forwarded_from_sender = 'Deleted Account'
				WHERE conversation_id = $1
				  AND is_forwarded = TRUE
				  AND forwarded_from_sender <> ''
				  AND forwarded_from_sender <> 'Deleted Account'
				  AND (
					($2 <> '' AND forwarded_from_sender = $2)
					OR ($3 <> '' AND forwarded_from_sender = $3)
				  )
			`, convID, oldUsername, oldDisplayName); err != nil {
				return fmt.Errorf("scrub forwarded attribution: %w", err)
			}
			return nil
		}

		cleanupCandidates := make(map[uuid.UUID]string)
		var pendingDeleteConvs []uuid.UUID

		for _, convID := range groupConvIDs {
			var isGroup bool
			err := tx.QueryRowContext(ctx, `
				SELECT is_group FROM conversations WHERE id = $1 FOR UPDATE
			`, convID).Scan(&isGroup)
			if errors.Is(err, sql.ErrNoRows) {
				continue // Group concurrently deleted before lock acquisition.
			}
			if err != nil {
				return fmt.Errorf("lock group conversation %s: %w", convID, err)
			}
			if !isGroup {
				continue
			}

			pRows, err := tx.QueryContext(ctx, `
				SELECT cp.user_id, cp.role, cp.joined_at, COALESCE(u.account_status, 'active')
				FROM conversation_participants cp
				JOIN users u ON u.id = cp.user_id
				WHERE cp.conversation_id = $1
				ORDER BY cp.user_id ASC
				FOR UPDATE OF cp
			`, convID)
			if err != nil {
				return fmt.Errorf("lock group participants %s: %w", convID, err)
			}
			var participants []lockedGroupParticipant
			callerFound := false
			callerRole := ""
			for pRows.Next() {
				var p lockedGroupParticipant
				if err := pRows.Scan(&p.userID, &p.role, &p.joinedAt, &p.accountStatus); err != nil {
					pRows.Close()
					return fmt.Errorf("scan group participant %s: %w", convID, err)
				}
				participants = append(participants, p)
				if p.userID == job.UserID {
					callerFound = true
					callerRole = p.role
				}
			}
			if err := pRows.Err(); err != nil {
				pRows.Close()
				return fmt.Errorf("iterate group participants %s: %w", convID, err)
			}
			pRows.Close()

			if !callerFound {
				continue // User already removed or left before lock acquisition.
			}

			successorID, hasSuccessor := pickGroupSuccessor(participants, job.UserID)
			invalidatedConvs = append(invalidatedConvs, convID)

			if callerRole == "owner" {
				if hasSuccessor {
					promRes, err := tx.ExecContext(ctx, `
						UPDATE conversation_participants SET role = 'owner'
						WHERE conversation_id = $1 AND user_id = $2
					`, convID, successorID)
					if err != nil {
						return fmt.Errorf("promote group successor: %w", err)
					}
					if promRows, err := promRes.RowsAffected(); err != nil || promRows != 1 {
						return fmt.Errorf("promote group successor conflict for %s user %s: affected %d rows", convID, successorID, promRows)
					}

					creatorRes, err := tx.ExecContext(ctx, `
						UPDATE conversations SET creator_id = $1 WHERE id = $2
					`, successorID, convID)
					if err != nil {
						return fmt.Errorf("update group creator: %w", err)
					}
					if creatorRows, err := creatorRes.RowsAffected(); err != nil || creatorRows != 1 {
						return fmt.Errorf("update group creator conflict for %s: affected %d rows", convID, creatorRows)
					}

					delRes, err := tx.ExecContext(ctx, `
						DELETE FROM conversation_participants
						WHERE conversation_id = $1 AND user_id = $2
					`, convID, job.UserID)
					if err != nil {
						return fmt.Errorf("remove group owner: %w", err)
					}
					if delRows, err := delRes.RowsAffected(); err != nil || delRows != 1 {
						return fmt.Errorf("remove group owner conflict for %s: affected %d rows", convID, delRows)
					}

					var ownerCount int
					if err := tx.QueryRowContext(ctx, `
						SELECT COUNT(*) FROM conversation_participants WHERE conversation_id = $1 AND role = 'owner'
					`, convID).Scan(&ownerCount); err != nil || ownerCount != 1 {
						return fmt.Errorf("group ownership invariant violation for %s (owner count=%d)", convID, ownerCount)
					}
					if err := scrubForwardedAttributionTx(convID, true); err != nil {
						return err
					}

					pendingEvents = append(pendingEvents,
						postCommitGroupEvent{
							convID:    convID,
							eventType: messaging.EventGroupRoleUpdated,
							payload: map[string]any{
								"conversation_id": convID,
								"user_id":         successorID,
								"role":            "owner",
							},
						},
						postCommitGroupEvent{
							convID:    convID,
							eventType: messaging.EventGroupMemberLeft,
							payload: map[string]any{
								"conversation_id": convID,
								"user_id":         job.UserID,
							},
						},
					)
				} else {
					// No eligible successor: stage empty group for deletion after global file locks.
					if err := w.prepareConversationForDeletionTx(ctx, tx, convID, cleanupCandidates); err != nil {
						return fmt.Errorf("prepare delete empty group %s: %w", convID, err)
					}
					pendingDeleteConvs = append(pendingDeleteConvs, convID)
				}
			} else if !hasSuccessor {
				// Defensive guard: never leave a 0-member group if non-owner was the last member.
				if err := w.prepareConversationForDeletionTx(ctx, tx, convID, cleanupCandidates); err != nil {
					return fmt.Errorf("prepare delete last-member group %s: %w", convID, err)
				}
				pendingDeleteConvs = append(pendingDeleteConvs, convID)
			} else {
				delRes, err := tx.ExecContext(ctx, `
					DELETE FROM conversation_participants
					WHERE conversation_id = $1 AND user_id = $2
				`, convID, job.UserID)
				if err != nil {
					return fmt.Errorf("remove group member: %w", err)
				}
				if delRows, err := delRes.RowsAffected(); err != nil || delRows != 1 {
					return fmt.Errorf("remove group member conflict for %s: affected %d rows", convID, delRows)
				}
				if err := scrubForwardedAttributionTx(convID, true); err != nil {
					return err
				}
				pendingEvents = append(pendingEvents, postCommitGroupEvent{
					convID:    convID,
					eventType: messaging.EventGroupMemberLeft,
					payload: map[string]any{
						"conversation_id": convID,
						"user_id":         job.UserID,
					},
				})
			}
		}

		// 3. Handle 1:1 conversations following conversations -> messages -> files lock order.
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
			var dummy int
			if err := tx.QueryRowContext(ctx, `SELECT 1 FROM conversations WHERE id = $1 FOR UPDATE`, dm.convID).Scan(&dummy); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				return fmt.Errorf("lock 1:1 conversation %s: %w", dm.convID, err)
			}
			// Re-check peer account_status after acquiring the conversation row lock
			// so concurrent mutual DM erasures never leave orphan 1:1 conversations.
			var currentOtherStatus string
			_ = tx.QueryRowContext(ctx, `
				SELECT COALESCE(u_other.account_status, 'active')
				FROM conversations c
				JOIN users u_other ON u_other.id = CASE WHEN c.participant_a = $1 THEN c.participant_b ELSE c.participant_a END
				WHERE c.id = $2
			`, job.UserID, dm.convID).Scan(&currentOtherStatus)
			if currentOtherStatus == "" {
				currentOtherStatus = dm.otherStatus
			}
			if currentOtherStatus == "deletion_completed" {
				if err := w.prepareConversationForDeletionTx(ctx, tx, dm.convID, cleanupCandidates); err != nil {
					return fmt.Errorf("prepare delete mutual-deleted 1:1 conv %s: %w", dm.convID, err)
				}
				pendingDeleteConvs = append(pendingDeleteConvs, dm.convID)
				invalidatedConvs = append(invalidatedConvs, dm.convID)
			} else {
				// Lock messages in deterministic ID order after conversation lock.
				if _, err := tx.ExecContext(ctx, `
					SELECT id FROM messages WHERE conversation_id = $1 ORDER BY id ASC FOR UPDATE
				`, dm.convID); err != nil {
					return fmt.Errorf("lock 1:1 messages: %w", err)
				}
				if err := scrubForwardedAttributionTx(dm.convID, false); err != nil {
					return err
				}

				if _, err := tx.ExecContext(ctx, `
					INSERT INTO deleted_messages_for_user (user_id, message_id)
					SELECT $1, id FROM messages WHERE conversation_id = $2
					ON CONFLICT (user_id, message_id) DO NOTHING
				`, job.UserID, dm.convID); err != nil {
					return fmt.Errorf("mark 1:1 messages deleted for departing user: %w", err)
				}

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

		// 8. Complete job, emit transactional cross-replica notifications, and write audit entry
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

		seenInvalidated := make(map[uuid.UUID]struct{}, len(invalidatedConvs))
		uniqueInvalidated := make([]uuid.UUID, 0, len(invalidatedConvs))
		for _, cid := range invalidatedConvs {
			if _, seen := seenInvalidated[cid]; seen {
				continue
			}
			seenInvalidated[cid] = struct{}{}
			uniqueInvalidated = append(uniqueInvalidated, cid)
			if err := messaging.PublishParticipantInvalidationTx(ctx, tx, cid); err != nil {
				return fmt.Errorf("publish participant invalidation %s: %w", cid, err)
			}
		}

		_, _ = tx.ExecContext(ctx, `
			INSERT INTO account_deletion_audit (operation_id, user_id_hash, event, details)
			VALUES ($1, $2, 'erasure_completed', 'personal data erased; shared references preserved')
		`, job.ID, hashUserID(job.UserID))

		postCommitConvs = uniqueInvalidated
		postCommitEvents = pendingEvents
		return nil
	}); err != nil {
		return err
	}

	// 9. Post-commit local Hub cache invalidation and group realtime broadcasts
	if w.hub != nil {
		for _, convID := range postCommitConvs {
			w.hub.InvalidateParticipantCache(convID)
		}
		if w.msgSvc != nil {
			for _, ev := range postCommitEvents {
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
