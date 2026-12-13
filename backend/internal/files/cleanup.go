package files

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// CleanupJob represents an item in the storage cleanup transactional outbox.
type CleanupJob struct {
	ID           uuid.UUID
	FileID       uuid.UUID
	DriveFileID  string
	Status       string
	AttemptCount int
	MaxAttempts  int
	LastError    sql.NullString
	NextRetryAt  time.Time
	CreatedAt    time.Time
	CompletedAt  sql.NullTime
}

// CleanupWorker processes storage_cleanup_jobs to ensure durable cleanup of orphaned avatars.
type CleanupWorker struct {
	svc    *Service
	stopCh chan struct{}
	mu     sync.Mutex
	wg     sync.WaitGroup
}

// NewCleanupWorker initializes a new storage cleanup worker.
func NewCleanupWorker(svc *Service) *CleanupWorker {
	return &CleanupWorker{
		svc:    svc,
		stopCh: make(chan struct{}),
	}
}

// Start begins the periodic background processing of cleanup jobs.
func (w *CleanupWorker) Start(ctx context.Context) {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				if _, err := w.ProcessPendingJobs(ctx); err != nil {
					log.Printf("cleanup worker: error processing jobs: %v", err)
				}
			case <-w.stopCh:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
}

// Stop gracefully shuts down the background worker.
func (w *CleanupWorker) Stop() {
	w.mu.Lock()
	select {
	case <-w.stopCh:
	default:
		close(w.stopCh)
	}
	w.mu.Unlock()
	w.wg.Wait()
}

// ProcessPendingJobs processes pending or failed cleanup jobs whose retry deadline has passed.
func (w *CleanupWorker) ProcessPendingJobs(ctx context.Context) (int, error) {
	if w.svc == nil || w.svc.db == nil || w.svc.provider == nil || !w.svc.provider.IsConfigured() {
		return 0, nil
	}

	rows, err := w.svc.db.QueryContext(ctx, `
		WITH claimed AS (
			UPDATE storage_cleanup_jobs
			SET status = 'in_progress',
			    next_retry_at = now() + interval '5 minutes'
			WHERE id IN (
				SELECT id FROM storage_cleanup_jobs
				WHERE status IN ('pending', 'failed', 'in_progress')
				  AND next_retry_at <= now()
				  AND attempt_count < max_attempts
				ORDER BY created_at ASC
				LIMIT 20
				FOR UPDATE SKIP LOCKED
			)
			RETURNING id, file_id, drive_file_id, status, attempt_count, max_attempts, next_retry_at, created_at
		)
		SELECT id, file_id, drive_file_id, status, attempt_count, max_attempts, next_retry_at
		FROM claimed
		ORDER BY created_at ASC
	`)
	if err != nil {
		return 0, fmt.Errorf("query cleanup jobs: %w", err)
	}
	defer rows.Close()

	var jobs []CleanupJob
	for rows.Next() {
		var j CleanupJob
		var fileIDNull sql.NullString
		if err := rows.Scan(&j.ID, &fileIDNull, &j.DriveFileID, &j.Status, &j.AttemptCount, &j.MaxAttempts, &j.NextRetryAt); err != nil {
			return 0, fmt.Errorf("scan cleanup job: %w", err)
		}
		if fileIDNull.Valid {
			j.FileID, _ = uuid.Parse(fileIDNull.String)
		}
		jobs = append(jobs, j)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	processed := 0
	for _, job := range jobs {
		// 1. Verify zero active references across avatars, group avatars, and live message attachments
		if job.FileID != uuid.Nil {
			skipCleanup := false
			txErr := RunInTx(ctx, w.svc.db, func(tx *sql.Tx) error {
				if err := LockFileForUpdate(ctx, tx, job.FileID); err != nil {
					if errors.Is(err, ErrFileNotFound) {
						return nil
					}
					return err
				}
				hasRefs, err := HasActiveFileReferences(ctx, tx, job.FileID)
				if err != nil {
					return err
				}
				if hasRefs {
					// File is actively referenced; cancel cleanup safely without deletion and restore active status
					if _, err := tx.ExecContext(ctx, `
						UPDATE storage_cleanup_jobs
						SET status = 'completed', completed_at = now(), last_error = 'skipped: active reference exists'
						WHERE id = $1
					`, job.ID); err != nil {
						return err
					}
					if _, err := tx.ExecContext(ctx, `UPDATE files SET status = 'active' WHERE id = $1`, job.FileID); err != nil {
						return err
					}
					skipCleanup = true
				}
				return nil
			})
			if txErr != nil {
				log.Printf("files.CleanupWorker: pre-delete reference check failed for file %s (job %s): %v", job.FileID, job.ID, txErr)
				continue
			}
			if skipCleanup {
				processed++
				continue
			}
		}

		// 2. Attempt deletion from Google Drive
		delErr := w.svc.provider.Delete(ctx, job.DriveFileID)
		isAlreadyDeleted := delErr == nil ||
			errors.Is(delErr, ErrFileNotFound) ||
			(delErr != nil && (strings.Contains(delErr.Error(), "api status 404:") || strings.Contains(delErr.Error(), "\"notFound\"")))

		if !isAlreadyDeleted {
			nextAttempt := job.AttemptCount + 1
			backoffSec := int(math.Pow(2, float64(nextAttempt)))
			if backoffSec > 300 {
				backoffSec = 300
			}
			status := "failed"
			if nextAttempt >= job.MaxAttempts {
				status = "abandoned"
			}
			dbCtx, dbCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			if _, uErr := w.svc.db.ExecContext(dbCtx, `
				UPDATE storage_cleanup_jobs
				SET status = $1, attempt_count = $2, last_error = $3,
				    next_retry_at = now() + ($4 || ' seconds')::interval
				WHERE id = $5
			`, status, nextAttempt, delErr.Error(), fmt.Sprintf("%d", backoffSec), job.ID); uErr != nil {
				log.Printf("cleanup worker: record failure for job %s: %v", job.ID, uErr)
			}
			dbCancel()
			continue
		}

		// 3. Mark cleanup job completed
		if _, uErr := w.svc.db.ExecContext(ctx, `
			UPDATE storage_cleanup_jobs
			SET status = 'completed', completed_at = now()
			WHERE id = $1
		`, job.ID); uErr != nil {
			log.Printf("cleanup worker: mark completed for job %s: %v", job.ID, uErr)
		}

		// 4. Re-verify active references under file-row lock before deleting database file record
		// (prevents concurrent reassignment race and avoids deleting on transient query errors).
		if job.FileID != uuid.Nil {
			tx, txErr := w.svc.db.BeginTx(ctx, nil)
			if txErr != nil {
				log.Printf("cleanup worker: begin final verify tx for %s: %v", job.FileID, txErr)
				continue
			}
			committed := false
			func() {
				defer func() {
					if !committed {
						_ = tx.Rollback()
					}
				}()
				if lErr := LockFileForUpdate(ctx, tx, job.FileID); lErr != nil {
					log.Printf("cleanup worker: lock file %s during final verify: %v", job.FileID, lErr)
					return
				}
				postRefs, rErr := HasActiveFileReferences(ctx, tx, job.FileID)
				if rErr != nil {
					log.Printf("cleanup worker: final ref check failed for %s: %v", job.FileID, rErr)
					return
				}
				if !postRefs {
					if _, dErr := tx.ExecContext(ctx, "DELETE FROM files WHERE id = $1", job.FileID); dErr != nil {
						log.Printf("cleanup worker: delete file %s: %v", job.FileID, dErr)
						return
					}
				} else {
					if _, uErr := tx.ExecContext(ctx, "UPDATE files SET status = 'active' WHERE id = $1", job.FileID); uErr != nil {
						log.Printf("cleanup worker: restore active file %s: %v", job.FileID, uErr)
						return
					}
					log.Printf("cleanup worker: file %s reassigned during cleanup; preserving file record", job.FileID)
				}
				if cErr := tx.Commit(); cErr == nil {
					committed = true
				}
			}()
		}

		processed++
	}

	return processed, nil
}
