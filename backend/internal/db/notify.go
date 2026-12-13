package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lib/pq"
)

const notifyPublishTimeout = 2 * time.Second

type notificationExecFunc func(ctx context.Context, query string, args ...any) (sql.Result, error)

func execNotification(ctx context.Context, execFn notificationExecFunc, channel, payload string) error {
	if _, err := execFn(ctx, "SELECT pg_notify($1, $2)", channel, payload); err != nil {
		// Never log payload or connection strings because notifications can carry hashed identifiers.
		log.Printf("db: pg_notify failed for channel=%s: %v", channel, err)
		return fmt.Errorf("pg_notify %s: %w", channel, err)
	}
	return nil
}

// PublishNotification sends a PostgreSQL NOTIFY payload on channel using a
// bounded, non-cancelable context so standalone invalidations still execute
// when the triggering request context has been canceled.
func PublishNotification(ctx context.Context, database *DB, channel, payload string) error {
	if database == nil {
		return errors.New("db.PublishNotification: nil database")
	}
	if channel == "" {
		return errors.New("db.PublishNotification: empty channel")
	}

	notifyCtx := context.Background()
	if ctx != nil {
		notifyCtx = context.WithoutCancel(ctx)
	}
	notifyCtx, cancel := context.WithTimeout(notifyCtx, notifyPublishTimeout)
	defer cancel()

	return execNotification(notifyCtx, database.ExecContext, channel, payload)
}

// PublishNotificationTx emits a PostgreSQL NOTIFY payload inside an active SQL
// transaction so PostgreSQL buffers delivery until Commit and discards it on Rollback.
func PublishNotificationTx(ctx context.Context, tx *sql.Tx, channel, payload string) error {
	if tx == nil {
		return errors.New("db.PublishNotificationTx: nil transaction")
	}
	if channel == "" {
		return errors.New("db.PublishNotificationTx: empty channel")
	}

	if ctx == nil {
		ctx = context.Background()
	}
	notifyCtx, cancel := context.WithTimeout(ctx, notifyPublishTimeout)
	defer cancel()

	return execNotification(notifyCtx, tx.ExecContext, channel, payload)
}

// NotifyBus coordinates a single PostgreSQL LISTEN/NOTIFY connection shared
// across multiple independent channels and tracks listener health transitions.
type NotifyBus struct {
	connStr string

	subMu    sync.RWMutex
	handlers map[string]func(string)
	order    []string
	healthCb []func(healthy bool)

	stateMu           sync.Mutex
	listener          *pq.Listener
	gen               uint64
	connUp            bool
	initialListenDone bool
	closed            bool
	stopCh            chan struct{}

	healthy atomic.Bool
}

// NewNotifyBus constructs a shared PostgreSQL LISTEN/NOTIFY bus for connStr.
func NewNotifyBus(connStr string) *NotifyBus {
	return &NotifyBus{
		connStr:  connStr,
		handlers: make(map[string]func(string)),
		stopCh:   make(chan struct{}),
	}
}

// IsHealthy reports whether the shared PostgreSQL listener is connected and
// actively listening on all subscribed channels.
func (b *NotifyBus) IsHealthy() bool {
	if b == nil {
		return false
	}
	return b.healthy.Load()
}

// Subscribe registers a handler for notifications delivered on channel.
// Subscriptions should be registered before calling Start.
func (b *NotifyBus) Subscribe(channel string, handler func(payload string)) {
	if b == nil || channel == "" || handler == nil {
		return
	}
	b.subMu.Lock()
	if _, exists := b.handlers[channel]; !exists {
		b.order = append(b.order, channel)
	}
	b.handlers[channel] = handler
	b.subMu.Unlock()
}

// OnHealthChange registers a callback invoked whenever listener health changes.
// Subscribers are notified immediately with false while unhealthy so fail-closed
// behavior applies even before Start succeeds.
func (b *NotifyBus) OnHealthChange(fn func(healthy bool)) {
	if b == nil || fn == nil {
		return
	}
	b.subMu.Lock()
	b.healthCb = append(b.healthCb, fn)
	b.subMu.Unlock()
	fn(b.IsHealthy())
}

func (b *NotifyBus) setHealthLocked(healthy bool) {
	b.subMu.RLock()
	cbs := make([]func(bool), len(b.healthCb))
	copy(cbs, b.healthCb)
	b.subMu.RUnlock()

	if !healthy {
		b.healthy.Store(false)
		for _, cb := range cbs {
			cb(false)
		}
		return
	}

	// Subscribers flush potentially stale caches during cb(true) before enabling reads.
	for _, cb := range cbs {
		cb(true)
	}
	b.healthy.Store(true)
}

// Start opens the shared PostgreSQL LISTEN connection, registers all subscribed
// channels, and keeps reconnecting in the background if startup or later IO fails.
func (b *NotifyBus) Start() error {
	if b == nil {
		return errors.New("db.NotifyBus: nil bus")
	}

	b.subMu.RLock()
	channels := make([]string, len(b.order))
	copy(channels, b.order)
	b.subMu.RUnlock()
	if len(channels) == 0 {
		return errors.New("db.NotifyBus: no subscribed channels")
	}

	b.stateMu.Lock()
	if b.closed {
		b.stateMu.Unlock()
		return errors.New("db.NotifyBus: bus closed")
	}
	b.gen++
	myGen := b.gen
	oldListener := b.listener
	oldStop := b.stopCh
	b.listener = nil
	b.connUp = false
	b.initialListenDone = false
	b.stopCh = make(chan struct{})
	stopCh := b.stopCh
	b.setHealthLocked(false)
	b.stateMu.Unlock()

	if oldStop != nil && !isChanClosed(oldStop) {
		close(oldStop)
	}
	if oldListener != nil {
		_ = oldListener.Close()
	}

	firstAttemptErrCh := make(chan error, 1)
	var firstAttemptOnce sync.Once
	reportFirstErr := func(err error) {
		if err != nil {
			firstAttemptOnce.Do(func() {
				firstAttemptErrCh <- err
			})
		}
	}

	listener := pq.NewListener(b.connStr, 250*time.Millisecond, 30*time.Second, func(ev pq.ListenerEventType, err error) {
		b.stateMu.Lock()
		if b.closed || b.gen != myGen {
			b.stateMu.Unlock()
			return
		}
		switch ev {
		case pq.ListenerEventConnected, pq.ListenerEventReconnected:
			b.connUp = true
			if b.initialListenDone {
				b.setHealthLocked(true)
			}
		case pq.ListenerEventDisconnected, pq.ListenerEventConnectionAttemptFailed:
			b.connUp = false
			b.setHealthLocked(false)
			if ev == pq.ListenerEventConnectionAttemptFailed {
				reportFirstErr(err)
			}
		}
		if err != nil {
			b.connUp = false
			b.setHealthLocked(false)
			reportFirstErr(err)
		}
		b.stateMu.Unlock()
	})

	b.stateMu.Lock()
	if b.closed || b.gen != myGen {
		b.stateMu.Unlock()
		_ = listener.Close()
		return errors.New("db.NotifyBus: bus closed")
	}
	b.listener = listener
	b.stateMu.Unlock()

	listenErrCh := make(chan error, 1)
	go func() {
		var listenErr error
		for _, ch := range channels {
			if err := listener.Listen(ch); err != nil && !errors.Is(err, pq.ErrChannelAlreadyOpen) {
				listenErr = fmt.Errorf("listen %s: %w", ch, err)
				break
			}
		}
		listenErrCh <- listenErr
	}()

	select {
	case err := <-listenErrCh:
		if err != nil {
			go b.runLoop(listener, myGen, channels, stopCh, nil, true)
			return err
		}
		b.markInitialReady(myGen)
		go b.runLoop(listener, myGen, channels, stopCh, nil, false)
		return nil
	case err := <-firstAttemptErrCh:
		go b.runLoop(listener, myGen, channels, stopCh, listenErrCh, true)
		return fmt.Errorf("notify connect: %w", err)
	case <-time.After(2 * time.Second):
		go b.runLoop(listener, myGen, channels, stopCh, listenErrCh, true)
		return errors.New("notify connect: timed out waiting for initial listener connection")
	case <-stopCh:
		_ = listener.Close()
		return errors.New("notify connect: bus closed")
	}
}

func (b *NotifyBus) markInitialReady(myGen uint64) {
	b.stateMu.Lock()
	if !b.closed && b.gen == myGen {
		b.initialListenDone = true
		if b.connUp {
			b.setHealthLocked(true)
		}
	}
	b.stateMu.Unlock()
}

func (b *NotifyBus) runLoop(listener *pq.Listener, myGen uint64, channels []string, stopCh <-chan struct{}, pendingListenCh <-chan error, retryListen bool) {
	if pendingListenCh != nil {
		select {
		case <-stopCh:
			return
		case err := <-pendingListenCh:
			if err == nil {
				retryListen = false
			}
		}
	}

	if retryListen {
		backoff := 250 * time.Millisecond
		for {
			select {
			case <-stopCh:
				return
			case <-time.After(backoff):
			}
			var failed error
			for _, ch := range channels {
				if err := listener.Listen(ch); err != nil && !errors.Is(err, pq.ErrChannelAlreadyOpen) {
					failed = err
					break
				}
			}
			if failed == nil {
				break
			}
			backoff *= 2
			if backoff > 10*time.Second {
				backoff = 10 * time.Second
			}
		}
	}

	b.markInitialReady(myGen)

	for {
		select {
		case n, ok := <-listener.Notify:
			if !ok {
				b.stateMu.Lock()
				if b.gen == myGen {
					b.connUp = false
					b.setHealthLocked(false)
				}
				b.stateMu.Unlock()
				return
			}
			if n == nil {
				// Defensive safety check if PQ delivers reconnect nil without event transition yet.
				b.stateMu.Lock()
				if !b.closed && b.gen == myGen && b.initialListenDone && b.connUp && !b.healthy.Load() {
					b.setHealthLocked(true)
				}
				b.stateMu.Unlock()
				continue
			}
			b.dispatch(n.Channel, n.Extra)
		case <-stopCh:
			return
		}
	}
}

func (b *NotifyBus) dispatch(channel, extra string) {
	b.subMu.RLock()
	handler := b.handlers[channel]
	b.subMu.RUnlock()
	if handler != nil {
		handler(extra)
	}
}

// Close shuts down the shared listener connection and marks subscribers unhealthy.
func (b *NotifyBus) Close() {
	if b == nil {
		return
	}
	b.stateMu.Lock()
	if b.closed {
		b.stateMu.Unlock()
		return
	}
	b.closed = true
	b.connUp = false
	l := b.listener
	b.listener = nil
	if b.stopCh != nil && !isChanClosed(b.stopCh) {
		close(b.stopCh)
	}
	b.setHealthLocked(false)
	b.stateMu.Unlock()
	if l != nil {
		_ = l.Close()
	}
}

func isChanClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
