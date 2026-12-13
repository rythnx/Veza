package messaging

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/rythnx/Veza/backend/internal/files"
)

const (
	defaultExpirationInterval  = 5 * time.Second
	defaultExpirationBatchSize = 100
	maxExpirationBatchesPerRun = 20
)

// ExpirationWorker periodically purges expired disappearing messages, their edit revisions,
// reactions, pins, and unreferenced file attachments in bounded, crash-safe batches.
type ExpirationWorker struct {
	svc       *Service
	interval  time.Duration
	batchSize int
	stopCh    chan struct{}
	stopOnce  sync.Once
}

// NewExpirationWorker creates an ExpirationWorker for the given messaging Service.
func NewExpirationWorker(svc *Service) *ExpirationWorker {
	return &ExpirationWorker{
		svc:       svc,
		interval:  defaultExpirationInterval,
		batchSize: defaultExpirationBatchSize,
		stopCh:    make(chan struct{}),
	}
}

// Start begins periodic background purging of expired disappearing messages.
func (w *ExpirationWorker) Start(ctx context.Context) {
	if w == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	interval := w.interval
	if interval <= 0 {
		interval = defaultExpirationInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if _, err := w.PurgeExpiredMessages(ctx); err != nil {
					log.Printf("messaging.ExpirationWorker: purge error: %v", err)
				}
			case <-w.stopCh:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
}

// Stop halts the background expiration purge worker.
func (w *ExpirationWorker) Stop() {
	if w == nil || w.stopCh == nil {
		return
	}
	w.stopOnce.Do(func() {
		close(w.stopCh)
	})
}

// PurgeExpiredMessages processes up to maxExpirationBatchesPerRun bounded batches of expired messages.
func (w *ExpirationWorker) PurgeExpiredMessages(ctx context.Context) (int, error) {
	if w == nil || w.svc == nil || w.svc.db == nil {
		return 0, nil
	}
	batchSize := w.batchSize
	if batchSize <= 0 {
		batchSize = defaultExpirationBatchSize
	}
	totalPurged := 0
	for i := 0; i < maxExpirationBatchesPerRun; i++ {
		if ctx.Err() != nil {
			return totalPurged, ctx.Err()
		}
		purged, err := w.PurgeExpiredBatch(ctx, batchSize)
		if err != nil {
			return totalPurged, err
		}
		totalPurged += purged
		if purged < batchSize {
			break
		}
	}
	return totalPurged, nil
}

// PurgeExpiredBatch atomically claims and hard-deletes up to limit expired messages
// using FOR UPDATE SKIP LOCKED so concurrent instances do not contend or deadlock,
// then queues any unreferenced attachments for Google Drive cleanup following the global
// messages -> files(sorted) lock hierarchy.
func (w *ExpirationWorker) PurgeExpiredBatch(ctx context.Context, limit int) (int, error) {
	if w == nil || w.svc == nil || w.svc.db == nil {
		return 0, nil
	}
	if limit <= 0 {
		limit = defaultExpirationBatchSize
	}

	var expiredByConv map[uuid.UUID][]uuid.UUID
	purgedCount := 0

	err := files.RunInTx(ctx, w.svc.db, func(tx *sql.Tx) error {
		// 1. Atomically claim expired message rows without blocking active edits/deletes.
		rows, err := tx.QueryContext(ctx, `
			SELECT id, conversation_id
			FROM messages
			WHERE expires_at IS NOT NULL
			  AND expires_at <= now()
			ORDER BY expires_at ASC, id ASC
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		`, limit)
		if err != nil {
			return fmt.Errorf("query expired messages: %w", err)
		}

		var expiredIDs []uuid.UUID
		expiredByConv = make(map[uuid.UUID][]uuid.UUID)
		for rows.Next() {
			var mid, cid uuid.UUID
			if err := rows.Scan(&mid, &cid); err != nil {
				rows.Close()
				return fmt.Errorf("scan expired message: %w", err)
			}
			expiredIDs = append(expiredIDs, mid)
			expiredByConv[cid] = append(expiredByConv[cid], mid)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("iterate expired messages: %w", err)
		}
		rows.Close()

		if len(expiredIDs) == 0 {
			return nil
		}

		// 2. Collect all distinct file IDs attached to the claimed expired messages before cascade deletion.
		candidates := make(map[uuid.UUID]string)
		var candidateFileIDs []uuid.UUID
		fRows, err := tx.QueryContext(ctx, `
			SELECT DISTINCT ma.file_id, COALESCE(f.drive_file_id, '')
			FROM message_attachments ma
			LEFT JOIN files f ON f.id = ma.file_id
			WHERE ma.message_id = ANY($1)
		`, pq.Array(expiredIDs))
		if err != nil {
			return fmt.Errorf("query attachments for expired messages: %w", err)
		}
		for fRows.Next() {
			var fid uuid.UUID
			var dfid string
			if err := fRows.Scan(&fid, &dfid); err != nil {
				fRows.Close()
				return fmt.Errorf("scan attachment file: %w", err)
			}
			candidates[fid] = dfid
			candidateFileIDs = append(candidateFileIDs, fid)
		}
		if err := fRows.Err(); err != nil {
			fRows.Close()
			return fmt.Errorf("iterate attachment files: %w", err)
		}
		fRows.Close()

		// 3. Delete expired messages (cascades message_revisions, message_attachments,
		//    message_reactions, pinned_messages, deleted_messages_for_user; sets reply_to_id NULL).
		res, err := tx.ExecContext(ctx, `
			DELETE FROM messages
			WHERE id = ANY($1)
		`, pq.Array(expiredIDs))
		if err != nil {
			return fmt.Errorf("delete expired messages: %w", err)
		}
		aff, _ := res.RowsAffected()
		purgedCount = int(aff)

		// 4. Lock candidate file rows in ascending UUID order and queue cleanup if unreferenced.
		return queueUnreferencedFilesTx(ctx, tx, candidateFileIDs, candidates)
	})
	if err != nil {
		return 0, fmt.Errorf("messaging.PurgeExpiredBatch: %w", err)
	}

	// 5. Notify connected participants after commit so live clients drop expired messages promptly.
	if w.svc.hub != nil && purgedCount > 0 {
		for cid, mids := range expiredByConv {
			participants, pErr := w.svc.GetConversationParticipants(ctx, cid)
			if pErr == nil && len(participants) > 0 {
				w.svc.hub.SendToUsers(participants, Event{
					Type: EventMessageExpired,
					Payload: map[string]any{
						"conversation_id": cid,
						"message_ids":     mids,
					},
				})
			}
		}
	}

	return purgedCount, nil
}
