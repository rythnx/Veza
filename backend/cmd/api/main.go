// Package main is the VEZA API server entry point.
//
// Architecture:
//   - Chi router for structured HTTP routing
//   - PostgreSQL (lib/pq) for all persistent data
//   - gorilla/websocket for real-time messaging
//   - Argon2id (golang.org/x/crypto) for all password and OTP hashing
//   - Google Drive API v3 (OAuth2 / Service Account) for binary storage
//   - Gmail SMTP for transactional email (OTP delivery)
//
// Environment variables — see backend/.env.example for the full list.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/rythnx/Veza/backend/internal/account"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/config"
	"github.com/rythnx/Veza/backend/internal/crypto"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/discover"
	"github.com/rythnx/Veza/backend/internal/email"
	"github.com/rythnx/Veza/backend/internal/files"
	"github.com/rythnx/Veza/backend/internal/gdrive"
	"github.com/rythnx/Veza/backend/internal/messaging"
	"github.com/rythnx/Veza/backend/internal/middleware"
	"github.com/rythnx/Veza/backend/internal/users"
)

// AppVersion defines the current release version of VEZA.
const AppVersion = "1.0.0"

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	// ─── Database ─────────────────────────────────────────────────────────────
	database, err := db.Connect(cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("db: %v", err)
	}
	defer database.Close()
	log.Println("db: connected")

	migCtx, migCancel := context.WithTimeout(context.Background(), 2*time.Minute)
	migStatus, err := database.RunMigrationsLocked(migCtx, "", cfg.AutoMigrate)
	migCancel()
	if err != nil {
		log.Printf("db: migration validation/execution error: %v (service starting in degraded unready mode)", err)
	} else {
		log.Printf("db: migrations applied and up-to-date (%d/%d applied, latest: %s)", migStatus.AppliedCount, migStatus.TotalCount, migStatus.LastVersion)
	}

	// ─── Services ─────────────────────────────────────────────────────────────
	authSvc := auth.NewService(database, cfg.OTPExpiryMinutes, cfg.OTPMaxAttempts)
	defer authSvc.Close()
	mailer := email.NewMailer(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUser, cfg.SMTPPassword, cfg.SMTPFrom)
	outboxSvc := email.NewOutboxService(database.DB, mailer, cfg.OutboxEncryptionKey, cfg.IsDev())
	outboxSvc.StartWorker(context.Background())
	defer outboxSvc.Stop()
	authSvc.SetOutbox(outboxSvc)

	hub := messaging.NewHub()
	defer hub.Close()
	ticketStore := messaging.NewTicketStore(60 * time.Second)
	defer ticketStore.Close()
	authSvc.SetRevocationHandler(func(ev auth.RevocationEvent) {
		switch ev.Type {
		case "session_id":
			if ev.SessionID != uuid.Nil {
				ticketStore.RevokeTicketsForSession(ev.SessionID)
				hub.DisconnectSession(ev.SessionID)
			}
		case "user_id":
			if ev.UserID != uuid.Nil {
				ticketStore.RevokeTicketsForUser(ev.UserID)
				hub.DisconnectUser(ev.UserID)
			}
		case "all":
			ticketStore.RevokeAllTickets()
			hub.DisconnectAll()
		case "reconnect":
			go hub.RevalidateOnce(authSvc.ValidateActiveSessions)
		}
	})
	notifyBus := db.NewNotifyBus(cfg.DatabaseURL)
	defer notifyBus.Close()
	authSvc.AttachNotificationBus(notifyBus)
	hub.AttachNotificationBus(notifyBus)
	if err := notifyBus.Start(); err != nil {
		log.Printf("db: notification bus warning: %v", err)
	}
	hub.StartSessionRevalidation(30*time.Second, authSvc.ValidateActiveSessions)
	messagingSvc := messaging.NewService(database, hub)
	hub.SetParticipantResolver(messagingSvc.GetConversationParticipants)
	usersSvc := users.NewService(database)
	cryptoSvc := crypto.NewService(database)
	discoverSvc := discover.NewService(database)

	var storageProvider gdrive.StorageProvider
	if cfg.IsGDriveConfigured() {
		var authMgr *gdrive.GoogleAuthManager
		var err error
		if cfg.GDriveRefreshToken != "" && cfg.GDriveClientID != "" {
			authMgr = gdrive.NewOAuth2Auth(cfg.GDriveClientID, cfg.GDriveClientSecret, cfg.GDriveRefreshToken, nil)
			log.Println("gdrive: using OAuth2 user refresh-token authentication")
		} else if cfg.GDriveServiceAccountJSON != "" || cfg.GDriveServiceAccountFile != "" {
			saSource := cfg.GDriveServiceAccountJSON
			if saSource == "" {
				saSource = cfg.GDriveServiceAccountFile
			}
			authMgr, err = gdrive.NewServiceAccountAuth(saSource, nil)
			if err != nil {
				log.Printf("gdrive: service account auth init error: %v", err)
			} else {
				log.Println("gdrive: using service account authentication")
			}
		} else {
			authMgr = gdrive.NewOAuth2Auth(cfg.GDriveClientID, cfg.GDriveClientSecret, cfg.GDriveRefreshToken, nil)
		}

		if authMgr != nil && authMgr.IsConfigured() {
			storageProvider = gdrive.NewGoogleDriveProvider(authMgr, cfg.GDriveAPIBaseURL, nil)
			log.Println("gdrive: Google Drive cloud storage provider initialized")
		} else {
			if cfg.IsDev() {
				log.Println("gdrive: credentials invalid; using dev mock storage (development mode only)")
				storageProvider = gdrive.NewMockStorageProvider(true)
			} else {
				log.Println("gdrive: ERROR: Google Drive credentials invalid; refusing mock fallback in production")
				storageProvider = nil
			}
		}
	} else {
		if cfg.IsDev() {
			log.Println("gdrive: credentials not configured; using dev mock storage (development mode only)")
			storageProvider = gdrive.NewMockStorageProvider(true)
		} else {
			log.Println("gdrive: ERROR: Google Drive credentials not configured; refusing mock fallback in production")
			storageProvider = nil
		}
	}

	folderMgr := gdrive.NewFolderManager(database, storageProvider, cfg.GDriveRootFolderName, cfg.GDriveRootFolderID)
	filesSvc := files.NewService(database, storageProvider, folderMgr, cfg.MaxFileSizeBytes)
	cleanupWorker := files.NewCleanupWorker(filesSvc)
	cleanupWorker.Start(context.Background())
	defer cleanupWorker.Stop()

	expirationWorker := messaging.NewExpirationWorker(messagingSvc)
	expirationWorker.Start(context.Background())
	defer expirationWorker.Stop()

	accountSvc := account.NewService(database, authSvc, hub)
	erasureWorker := account.NewErasureWorker(database, hub, messagingSvc)
	erasureWorker.Start(2 * time.Second)
	defer erasureWorker.Stop()

	if !mailer.IsConfigured() && !cfg.IsDev() {
		log.Fatal("email: SMTP credentials are required in production")
	}
	if !mailer.IsConfigured() && cfg.IsDev() {
		log.Println("email: SMTP not configured — OTPs will be logged to console in dev mode")
	}

	// ─── HTTP server ──────────────────────────────────────────────────────────
	r := chi.NewRouter()

	r.Use(chimw.RequestID)
	r.Use(middleware.TrustedRealIP(cfg.TrustedProxies, cfg.TrustCFConnectingIP))
	r.Use(chimw.Logger)
	r.Use(chimw.Recoverer)
	r.Use(chimw.Compress(5))
	r.Use(middleware.SecurityHeaders)
	r.Use(middleware.CORSForEnv(cfg.AllowedOrigins, cfg.IsDev()))
	r.Use(middleware.CSRFForEnv(cfg.AllowedOrigins, cfg.IsDev()))

	authn := middleware.NewAuthenticator(authSvc)
	authLimiter := middleware.RateLimitWithOptions(120, time.Minute, cfg.TrustedProxies, cfg.TrustCFConnectingIP)
	apiLimiter := middleware.RateLimitWithOptions(2400, time.Minute, cfg.TrustedProxies, cfg.TrustCFConnectingIP)

	originSet := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, o := range cfg.AllowedOrigins {
		o = strings.TrimRight(strings.TrimSpace(o), "/")
		if o != "" && o != "*" {
			originSet[o] = struct{}{}
		}
	}

	wsUpgrader := websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		CheckOrigin: func(r *http.Request) bool {
			origin := r.Header.Get("Origin")
			if cfg.IsDev() {
				if origin == "" {
					return true
				}
				return middleware.IsAllowedOriginWithMode(origin, originSet, r.Host, true)
			}
			if origin == "" || origin == "null" {
				// In production mode, reject empty or null Origin for browser WebSocket handshakes
				return false
			}
			return middleware.IsAllowedOriginWithMode(origin, originSet, r.Host, false)
		},
	}

	// ─── Routes ───────────────────────────────────────────────────────────────

	healthHandler := func(w http.ResponseWriter, r *http.Request) {
		migStatus := db.GetMigrationStatus()
		if !migStatus.IsHealthy {
			log.Printf("health: database migrations unhealthy: %s", migStatus.LastError)
			jsonError(w, "database migrations unhealthy", http.StatusServiceUnavailable)
			return
		}
		if err := database.PingContext(r.Context()); err != nil {
			jsonError(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		dbStats := database.Stats()
		jsonOK(w, map[string]any{
			"status":  "ok",
			"version": AppVersion,
			"migrations": map[string]any{
				"healthy":      migStatus.IsHealthy,
				"applied":      migStatus.AppliedCount,
				"total":        migStatus.TotalCount,
				"last_version": migStatus.LastVersion,
			},
			"db": map[string]any{
				"open_connections": dbStats.OpenConnections,
				"in_use":           dbStats.InUse,
				"idle":             dbStats.Idle,
				"wait_count":       dbStats.WaitCount,
				"wait_duration_ms": float64(dbStats.WaitDuration.Microseconds()) / 1000.0,
			},
		})
	}

	r.Get("/health", healthHandler)

	r.Get("/live", func(w http.ResponseWriter, r *http.Request) {
		jsonOK(w, map[string]string{
			"status":  "alive",
			"version": AppVersion,
		})
	})

	r.Get("/ready", func(w http.ResponseWriter, r *http.Request) {
		migStatus := db.GetMigrationStatus()
		if !migStatus.IsHealthy {
			log.Printf("ready: database migrations unhealthy: %s", migStatus.LastError)
			jsonError(w, "service not ready: database migrations unhealthy", http.StatusServiceUnavailable)
			return
		}
		if err := database.PingContext(r.Context()); err != nil {
			jsonError(w, "service not ready: database ping failed", http.StatusServiceUnavailable)
			return
		}
		if !cfg.IsDev() && (storageProvider == nil || !storageProvider.IsConfigured()) {
			jsonError(w, "service not ready: production cloud storage not configured", http.StatusServiceUnavailable)
			return
		}
		jsonOK(w, map[string]string{
			"status":  "ready",
			"version": AppVersion,
		})
	})

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(middleware.JSON)
		r.Use(middleware.BodyLimitForUploadPaths(2*1024*1024, "/api/v1/files", "/api/v1/users/me/avatar"))
		r.Use(apiLimiter)

		r.Get("/health", healthHandler)

		// Auth — public with stricter rate limit
		r.Route("/auth", func(r chi.Router) {
			r.Use(authLimiter)
			r.Post("/register", handleRegister(authSvc, mailer, cfg.IsDev()))
			r.Post("/verify-email", handleVerifyEmail(authSvc, cfg))
			r.Post("/resend-verification", handleResendVerification(authSvc, mailer, cfg.IsDev()))
			r.Post("/login", handleLogin(authSvc, cfg))
			r.Post("/forgot-password", handleForgotPassword(authSvc, mailer, cfg.IsDev()))
			r.Post("/reset-password", handleResetPassword(authSvc, hub))

			// Protected
			r.With(authn.Required).Post("/logout", handleLogout(authSvc, hub, cfg))
			r.With(authn.Required).Get("/me", handleMe(database, cfg))
			r.With(authn.Required).Get("/sessions", handleListSessions(authSvc))
			r.With(authn.Required).Delete("/sessions/{sessionID}", handleRevokeSessionWithHub(authSvc, hub, ticketStore))
		})

		// Users — protected
		r.Route("/users", func(r chi.Router) {
			r.Use(authn.Required)
			r.Get("/me", handleMe(database, cfg))
			r.Get("/search", handleUserSearch(usersSvc))
			r.Get("/blocked", handleListBlocked(usersSvc))
			r.Post("/blocked/{targetID}", handleBlockUser(usersSvc))
			r.Delete("/blocked/{targetID}", handleUnblockUser(usersSvc))
			r.Get("/{userID}", handleGetProfile(usersSvc))
			r.Patch("/me", handleUpdateProfile(usersSvc, authSvc))
			r.Post("/me/avatar", handleUploadAvatar(filesSvc, authSvc, cfg.MaxFileSizeBytes))
		})

		// Settings — protected
		r.Route("/settings", func(r chi.Router) {
			r.Use(authn.Required)
			r.Get("/", handleGetSettings(usersSvc))
			r.Put("/", handleUpdateSettings(usersSvc))
		})

		// Account Management — protected
		r.Route("/account", func(r chi.Router) {
			r.Use(authn.Required)
			r.With(authLimiter).Delete("/", handleDeleteAccount(accountSvc, cfg))
		})

		// Conversations — protected
		r.Route("/conversations", func(r chi.Router) {
			r.Use(authn.Required)
			r.Get("/", handleListConversations(messagingSvc))
			r.Post("/", handleGetOrCreateConversation(messagingSvc))
			r.Post("/group", handleCreateGroupConversation(messagingSvc))
			r.Route("/{convID}", func(r chi.Router) {
				r.Delete("/", handleDeleteConversation(messagingSvc))
				r.Post("/archive", handleSetConversationArchived(messagingSvc))
				r.Patch("/settings", handleUpdateConversationSettings(messagingSvc))
				r.Get("/pins", handleGetPinnedMessages(messagingSvc))
				r.With(authLimiter).Post("/export", handleExportChatArchive(filesSvc))
				r.Get("/members", handleGetGroupMembers(messagingSvc))
				r.Post("/members", handleAddGroupMembers(messagingSvc))
				r.Delete("/members/{targetUserID}", handleRemoveGroupMember(messagingSvc))
				r.Put("/members/{targetUserID}/role", handleUpdateGroupMemberRole(messagingSvc))
				r.Post("/leave", handleLeaveGroup(messagingSvc))
				r.Patch("/group", handleUpdateGroupMetadata(messagingSvc))
				r.Post("/join", handleJoinPublicGroup(messagingSvc))
				r.Route("/messages", func(r chi.Router) {
					r.Get("/", handleGetMessages(messagingSvc))
					r.Post("/", handleSendMessage(messagingSvc))
					r.Post("/read", handleMarkRead(messagingSvc))
					r.Route("/{msgID}", func(r chi.Router) {
						r.Patch("/", handleEditMessage(messagingSvc))
						r.Delete("/", handleDeleteMessage(messagingSvc))
						r.Post("/reactions", handleAddReaction(messagingSvc))
						r.Delete("/reactions", handleRemoveReaction(messagingSvc))
						r.Post("/pin", handlePinMessage(messagingSvc))
						r.Delete("/pin", handleUnpinMessage(messagingSvc))
					})
				})
			})
		})

		// Chat Folders — protected
		r.Route("/folders", func(r chi.Router) {
			r.Use(authn.Required)
			r.Get("/", handleListFolders(messagingSvc))
			r.Post("/", handleCreateFolder(messagingSvc))
			r.Route("/{folderID}", func(r chi.Router) {
				r.Patch("/", handleUpdateFolder(messagingSvc))
				r.Delete("/", handleDeleteFolder(messagingSvc))
			})
		})

		// Discover & Exploration — protected
		r.Route("/discover", func(r chi.Router) {
			r.Use(authn.Required)
			r.Get("/people", handleGetDiscoverPeople(discoverSvc))
			r.Get("/groups", handleGetDiscoverGroups(discoverSvc))
			r.Get("/search", handleSearchDiscover(discoverSvc))
			r.Post("/hide", handleHideRecommendation(discoverSvc))
			r.Post("/report", handleReport(discoverSvc))
			r.Get("/preferences", handleGetDiscoverPreferences(discoverSvc))
			r.Patch("/preferences", handleUpdateDiscoverPreferences(discoverSvc))
		})

		// Files & Media
		r.Route("/files", func(r chi.Router) {
			r.With(authn.Required).Post("/", handleUploadFile(filesSvc, cfg.MaxFileSizeBytes))
			r.With(authn.Optional).Get("/{fileID}", handleGetFile(filesSvc, messagingSvc, hub))
			r.With(authn.Required).Post("/{fileID}/consume", handleConsumeViewOnce(filesSvc, messagingSvc, hub))
			r.With(authn.Required).Delete("/{fileID}", handleDeleteFile(filesSvc))
		})

		// Storage Health Check & Administration
		r.Route("/storage", func(r chi.Router) {
			r.With(authn.Required).Get("/health", handleStorageHealth(storageProvider))
		})

		// Crypto / E2EE prekeys & key vault — protected
		r.Route("/crypto", func(r chi.Router) {
			r.Use(authn.Required)
			r.Post("/prekeys", handleUploadPrekeys(cryptoSvc))
			r.Get("/prekeys/{userID}", handleGetPrekeyBundle(cryptoSvc))
			r.With(authLimiter).Post("/prekeys/{userID}/claim", handleClaimPrekeyBundle(cryptoSvc))
			r.Get("/identity/status", handleGetIdentityStatus(cryptoSvc))
			r.With(authLimiter).Post("/identity/replace", handleReplaceIdentity(cryptoSvc, authSvc))
			r.Get("/vault", handleGetKeyVault(cryptoSvc))
			r.Post("/vault", handleSaveKeyVault(cryptoSvc))
		})

		// WebSocket Ticket — protected (issues single-use 60s ticket for WebSocket upgrade)
		r.With(authn.Required).Post("/ws/ticket", handleCreateWSTicketWithAuth(ticketStore, authSvc))

		// WebSocket (requires single-use ticket via ?ticket= or Bearer header)
		r.Get("/ws", handleWebSocket(ticketStore, authSvc, hub, wsUpgrader))
	})

	// ─── Static files & SPA routing ───────────────────────────────────────────
	staticDir := os.Getenv("STATIC_DIR")
	if staticDir == "" {
		candidates := []string{"frontend/dist", "../frontend/dist", "./dist"}
		for _, c := range candidates {
			if info, err := os.Stat(c); err == nil && info.IsDir() {
				staticDir = c
				break
			}
		}
	}
	if staticDir != "" {
		log.Printf("server: serving static frontend from %s", staticDir)
		fs := http.FileServer(http.Dir(staticDir))
		r.Get("/*", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api") || r.URL.Path == "/health" || r.URL.Path == "/ready" {
				http.NotFound(w, r)
				return
			}
			filePath := filepath.Join(staticDir, filepath.Clean(r.URL.Path))
			if info, err := os.Stat(filePath); err == nil && !info.IsDir() {
				// Cache immutable assets (Vite hashed bundles, images) for 1 year
				if strings.HasPrefix(r.URL.Path, "/assets/") || strings.HasPrefix(r.URL.Path, "/brand/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					w.Header().Set("Cache-Control", "no-cache")
				}
				fs.ServeHTTP(w, r)
				return
			}
			// HTML SPA shell must never be aggressively cached to guarantee instant updates
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			w.Header().Set("Pragma", "no-cache")
			w.Header().Set("Expires", "0")
			http.ServeFile(w, r, filepath.Join(staticDir, "index.html"))
		})
	}

	// ─── Start server ─────────────────────────────────────────────────────────
	srv := &http.Server{
		Addr:              cfg.Addr(),
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	ln, err := net.Listen("tcp", cfg.Addr())
	if err != nil {
		log.Fatalf("server: listen %s failed: %v", cfg.Addr(), err)
	}
	log.Printf("server: successfully bound and listening on %s (env=%s)", ln.Addr().String(), cfg.Env)

	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()

	sig := <-quit
	log.Printf("server: received signal %v, shutting down gracefully...", sig)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Fatalf("server: shutdown error: %v", err)
	}
	log.Println("server: stopped")
}

// ─── Auth handlers ────────────────────────────────────────────────────────────

func handleRegister(svc *auth.Service, mailer *email.Mailer, devMode bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Username    string `json:"username"`
			Email       string `json:"email"`
			Password    string `json:"password"`
			DisplayName string `json:"display_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}

		user, otp, err := svc.Register(r.Context(), auth.RegisterInput{
			Username:    in.Username,
			Email:       in.Email,
			Password:    in.Password,
			DisplayName: in.DisplayName,
		})
		if err != nil {
			switch err {
			case auth.ErrUsernameTaken:
				jsonErrorWithCode(w, "username already taken", "USERNAME_TAKEN", http.StatusConflict)
			case auth.ErrEmailTaken:
				jsonErrorWithCode(w, "This email is already registered. Please log in.", "EMAIL_ALREADY_REGISTERED", http.StatusConflict)
			case auth.ErrWeakPassword:
				jsonError(w, "password must be at least 8 characters with uppercase, lowercase and a digit", http.StatusUnprocessableEntity)
			case auth.ErrInvalidUsername:
				jsonError(w, "username must be 3-30 characters: letters, digits, underscores, hyphens only", http.StatusUnprocessableEntity)
			default:
				log.Printf("register: %v", err)
				jsonError(w, "registration failed", http.StatusInternalServerError)
			}
			return
		}

		// If outbox queue is not enabled, fallback to immediate direct SMTP dispatch
		if svc.Outbox() == nil && mailer != nil && mailer.IsConfigured() {
			go func(toEmail, toName, code, purpose string) {
				if err := mailer.SendOTP(toEmail, toName, code, purpose); err != nil {
					log.Printf("email: send failed for %s: %v", toEmail, err)
				} else {
					log.Printf("email: successfully sent %s code to %s", purpose, toEmail)
				}
			}(user.Email, user.DisplayName, otp, "registration")
		} else if svc.Outbox() == nil && !devMode && (mailer == nil || !mailer.IsConfigured()) {
			log.Printf("register: email service is not configured in production; cannot send verification code to %s", user.Email)
			jsonError(w, "email verification service is currently unavailable; please try again later", http.StatusServiceUnavailable)
			return
		}
		res := map[string]any{
			"user_id": user.ID,
			"message": "Check your email for a verification code.",
		}
		if devMode {
			log.Printf("DEV: registration OTP for %s: %s", user.Email, otp)
			res["dev_otp"] = otp
		}

		jsonStatus(w, http.StatusCreated, res)
	}
}

func handleVerifyEmail(svc *auth.Service, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			UserID string `json:"user_id"`
			OTP    string `json:"otp"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		userID, err := uuid.Parse(in.UserID)
		if err != nil {
			jsonError(w, "invalid user_id", http.StatusBadRequest)
			return
		}

		user, sess, err := svc.VerifyEmail(r.Context(), userID, in.OTP)
		if err != nil {
			switch err {
			case auth.ErrOTPInvalid:
				jsonError(w, "invalid or expired code", http.StatusUnprocessableEntity)
			case auth.ErrOTPMaxAttempts:
				jsonError(w, "too many attempts — request a new code", http.StatusTooManyRequests)
			default:
				log.Printf("verifyEmail: %v", err)
				jsonError(w, "verification failed", http.StatusInternalServerError)
			}
			return
		}

		setSessionCookie(w, r, cfg, sess.Token)
		jsonOK(w, map[string]any{
			"user": userToMap(user),
		})
	}
}

func handleResendVerification(svc *auth.Service, mailer *email.Mailer, devMode bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email string `json:"email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if in.Email == "" {
			jsonError(w, "email is required", http.StatusBadRequest)
			return
		}

		user, otp, err := svc.ResendVerification(r.Context(), in.Email)
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrResendCooldown), errors.Is(err, auth.ErrResendLimitExceeded):
				// Return uniform 200 to avoid unauthenticated account-state enumeration
				jsonOK(w, map[string]any{
					"message": "if this account exists and is unverified, a new code has been sent",
				})
			case errors.Is(err, auth.ErrOverloaded):
				jsonError(w, "server is overloaded, please try again shortly", http.StatusServiceUnavailable)
			default:
				log.Printf("resend-verification: %v", err)
				jsonError(w, "failed to resend verification code", http.StatusInternalServerError)
			}
			return
		}

		if svc.Outbox() == nil && user != nil && otp != "" {
			if mailer != nil && mailer.IsConfigured() {
				go func(toEmail, toName, code, purpose string) {
					if err := mailer.SendOTP(toEmail, toName, code, purpose); err != nil {
						log.Printf("resend-verification: email failed for %s: %v", toEmail, err)
					} else {
						log.Printf("resend-verification: successfully sent %s code to %s", purpose, toEmail)
					}
				}(user.Email, user.DisplayName, otp, "registration")
			} else if !devMode {
				log.Printf("resend-verification: email service is not configured in production")
				jsonError(w, "email verification service is currently unavailable; please try again later", http.StatusServiceUnavailable)
				return
			}
		}

		res := map[string]any{
			"message": "if this account exists and is unverified, a new code has been sent",
		}
		if devMode && otp != "" {
			res["dev_otp"] = otp
		}
		jsonOK(w, res)
	}
}

func handleLogin(svc *auth.Service, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}

		user, sess, err := svc.Login(r.Context(), in.Email, in.Password)
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrAccountLocked):
				jsonError(w, err.Error(), http.StatusTooManyRequests)
			case errors.Is(err, auth.ErrInvalidCredentials):
				jsonError(w, "invalid email or password", http.StatusUnauthorized)
			case errors.Is(err, auth.ErrNotVerified):
				jsonError(w, "email not verified — check your inbox", http.StatusForbidden)
			default:
				log.Printf("login: %v", err)
				jsonError(w, "login failed", http.StatusInternalServerError)
			}
			return
		}

		setSessionCookie(w, r, cfg, sess.Token)
		jsonOK(w, map[string]any{
			"user": userToMap(user),
		})
	}
}

func handleLogout(svc *auth.Service, hub *messaging.Hub, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		ctxSessionID := middleware.SessionIDFromContext(r.Context())
		token := extractToken(r)
		_, sesID, err := svc.LogoutSession(r.Context(), token)
		if err != nil {
			log.Printf("logout: %v", err)
			jsonError(w, "failed to revoke session", http.StatusInternalServerError)
			return
		}
		if sesID == uuid.Nil {
			sesID = ctxSessionID
		}
		if caller != nil && hub != nil && sesID != uuid.Nil {
			hub.DisconnectSession(sesID)
		}
		clearSessionCookie(w, r, cfg)
		jsonOK(w, map[string]string{"message": "logged out"})
	}
}

func handleDeleteAccount(accountSvc *account.Service, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		if caller == nil {
			jsonError(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var in struct {
			Password     string `json:"password"`
			Confirmation string `json:"confirmation"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if in.Password == "" {
			jsonError(w, "current password is required to delete your account", http.StatusBadRequest)
			return
		}

		op, err := accountSvc.RequestDeletion(r.Context(), caller.ID, in.Password, in.Confirmation)
		if err != nil {
			switch {
			case errors.Is(err, account.ErrInvalidConfirmation):
				jsonError(w, err.Error(), http.StatusBadRequest)
			case errors.Is(err, auth.ErrInvalidCredentials):
				jsonError(w, "invalid password", http.StatusUnauthorized)
			case errors.Is(err, auth.ErrOverloaded):
				jsonError(w, "server is busy; please try again shortly", http.StatusServiceUnavailable)
			case errors.Is(err, auth.ErrUserNotFound):
				jsonError(w, "account not found", http.StatusNotFound)
			default:
				log.Printf("deleteAccount: %v", err)
				jsonError(w, "failed to schedule account deletion", http.StatusInternalServerError)
			}
			return
		}

		clearSessionCookie(w, r, cfg)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(op)
	}
}

func handleMe(database *db.DB, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		if caller == nil {
			jsonError(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		// Backward compatibility & seamless migration:
		// If authenticated via Bearer token and veza_session cookie is absent,
		// automatically set the HttpOnly session cookie so the browser session is upgraded.
		if cookie, err := r.Cookie("veza_session"); err != nil || cookie.Value == "" {
			authHeader := r.Header.Get("Authorization")
			if strings.HasPrefix(authHeader, "Bearer ") {
				bearerToken := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
				if bearerToken != "" {
					setSessionCookie(w, r, cfg, bearerToken)
				}
			}
		}

		var u auth.User
		var isDiscoverable bool
		var rawInterests string
		err := database.QueryRowContext(r.Context(), `
			SELECT id, username, email, display_name, tagline, COALESCE(birthday, ''), avatar_file_id, is_verified, created_at, updated_at,
			       COALESCE(is_discoverable, TRUE), COALESCE(interests, '')
			FROM users WHERE id = $1
		`, caller.ID).Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Tagline, &u.Birthday, &u.AvatarFileID, &u.IsVerified, &u.CreatedAt, &u.UpdatedAt, &isDiscoverable, &rawInterests)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				jsonError(w, "user not found", http.StatusNotFound)
				return
			}
			log.Printf("handleMe: load profile for %s: %v", caller.ID, err)
			jsonError(w, "failed to load profile", http.StatusInternalServerError)
			return
		}
		m := userToMap(&u)
		m["is_discoverable"] = isDiscoverable
		m["isDiscoverable"] = isDiscoverable
		m["interests"] = rawInterests
		jsonOK(w, m)
	}
}

func handleForgotPassword(svc *auth.Service, mailer *email.Mailer, devMode bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email string `json:"email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}

		user, otp, err := svc.ForgotPassword(r.Context(), in.Email)
		if err != nil {
			log.Printf("forgotPassword: %v", err)
			// Always return success to prevent email enumeration
		}

		if user != nil && otp != "" {
			if svc.Outbox() == nil && mailer != nil && mailer.IsConfigured() {
				go func(toEmail, toName, code, purpose string) {
					if err := mailer.SendOTP(toEmail, toName, code, purpose); err != nil {
						log.Printf("forgot-password: send email failed for %s: %v", toEmail, err)
					} else {
						log.Printf("forgot-password: successfully sent %s code to %s", purpose, toEmail)
					}
				}(user.Email, user.DisplayName, otp, "password_reset")
			} else if svc.Outbox() == nil && !devMode {
				log.Printf("forgot-password: email service is not configured in production")
				jsonError(w, "email delivery service is currently unavailable; please try again later", http.StatusServiceUnavailable)
				return
			}
			if devMode {
				log.Printf("DEV: password reset OTP for %s: %s", user.Email, otp)
			}
		}

		// Always return 200 regardless of whether the email exists
		jsonOK(w, map[string]string{"message": "If that email is registered, a reset code has been sent."})
	}
}

func handleResetPassword(svc *auth.Service, hub *messaging.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email       string `json:"email"`
			OTP         string `json:"otp"`
			NewPassword string `json:"new_password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}

		userID, err := svc.ResetPassword(r.Context(), in.Email, in.OTP, in.NewPassword)
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrOTPInvalid), errors.Is(err, auth.ErrUserNotFound):
				jsonError(w, "invalid or expired code", http.StatusUnprocessableEntity)
			case errors.Is(err, auth.ErrOTPMaxAttempts):
				jsonError(w, "too many attempts", http.StatusTooManyRequests)
			case errors.Is(err, auth.ErrWeakPassword):
				jsonError(w, "password does not meet requirements", http.StatusUnprocessableEntity)
			case errors.Is(err, auth.ErrOverloaded):
				jsonError(w, "server is overloaded, please try again shortly", http.StatusServiceUnavailable)
			default:
				log.Printf("resetPassword: %v", err)
				jsonError(w, "invalid or expired code", http.StatusUnprocessableEntity)
			}
			return
		}

		// Disconnect all active WebSockets for this user
		if hub != nil && userID != uuid.Nil {
			hub.DisconnectUser(userID)
		}

		jsonOK(w, map[string]string{"message": "Password reset successfully. Please log in."})
	}
}

// ─── Users handlers ───────────────────────────────────────────────────────────

func handleUserSearch(svc *users.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		q := r.URL.Query().Get("q")

		limit := 20
		if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
			if parsed, err := strconv.Atoi(limitStr); err == nil && parsed > 0 && parsed <= 50 {
				limit = parsed
			}
		}

		profiles, err := svc.Search(r.Context(), caller.ID, q, limit)
		if err != nil {
			log.Printf("userSearch: %v", err)
			jsonError(w, "search failed", http.StatusInternalServerError)
			return
		}

		if profiles == nil {
			profiles = []users.Profile{}
		}
		jsonOK(w, profiles)
	}
}

func handleGetProfile(svc *users.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		callerID := uuid.Nil
		if caller != nil {
			callerID = caller.ID
		}

		userIDStr := chi.URLParam(r, "userID")
		userID, err := uuid.Parse(userIDStr)
		if err != nil {
			jsonError(w, "invalid user ID", http.StatusBadRequest)
			return
		}

		profile, err := svc.GetProfile(r.Context(), callerID, userID)
		if err != nil {
			if errors.Is(err, users.ErrUserNotFound) {
				jsonError(w, "user not found", http.StatusNotFound)
			} else {
				jsonError(w, "failed to get profile", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, profile)
	}
}

func handleUpdateProfile(svc *users.Service, authSvc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		var in struct {
			DisplayName *string `json:"display_name"`
			Tagline     *string `json:"tagline"`
			Birthday    *string `json:"birthday"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}

		profile, err := svc.UpdateProfile(r.Context(), caller.ID, users.UpdateProfileInput{
			DisplayName: in.DisplayName,
			Tagline:     in.Tagline,
			Birthday:    in.Birthday,
		})
		if err != nil {
			log.Printf("updateProfile: %v", err)
			switch {
			case errors.Is(err, auth.ErrInvalidDisplayName),
				errors.Is(err, auth.ErrInvalidTagline),
				errors.Is(err, auth.ErrInvalidBirthday):
				jsonError(w, err.Error(), http.StatusUnprocessableEntity)
			default:
				jsonError(w, "update failed", http.StatusInternalServerError)
			}
			return
		}

		// Invalidate cached auth sessions so fresh profile values load immediately on /auth/me
		if authSvc != nil {
			authSvc.InvalidateUserCache(caller.ID)
		}

		jsonOK(w, profile)
	}
}

func handleGetSettings(svc *users.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		st, err := svc.GetSettings(r.Context(), caller.ID)
		if err != nil {
			log.Printf("getSettings: %v", err)
			jsonError(w, "failed to get settings", http.StatusInternalServerError)
			return
		}
		jsonOK(w, st)
	}
}

func handleUpdateSettings(svc *users.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		var in map[string]any
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		st, err := svc.UpdateSettingsFromMap(r.Context(), caller.ID, in)
		if err != nil {
			log.Printf("updateSettings: %v", err)
			jsonError(w, "failed to update settings", http.StatusInternalServerError)
			return
		}
		jsonOK(w, st)
	}
}

func handleListBlocked(svc *users.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		list, err := svc.ListBlocked(r.Context(), caller.ID)
		if err != nil {
			log.Printf("listBlocked: %v", err)
			jsonError(w, "failed to list blocked users", http.StatusInternalServerError)
			return
		}
		if list == nil {
			list = []users.Profile{}
		}
		jsonOK(w, list)
	}
}

func handleBlockUser(svc *users.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		targetID, err := uuid.Parse(chi.URLParam(r, "targetID"))
		if err != nil {
			jsonError(w, "invalid user ID", http.StatusBadRequest)
			return
		}
		if err := svc.BlockUser(r.Context(), caller.ID, targetID); err != nil {
			log.Printf("blockUser: %v", err)
			jsonError(w, "failed to block user", http.StatusInternalServerError)
			return
		}
		jsonOK(w, map[string]string{"message": "user blocked"})
	}
}

func handleUnblockUser(svc *users.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		targetID, err := uuid.Parse(chi.URLParam(r, "targetID"))
		if err != nil {
			jsonError(w, "invalid user ID", http.StatusBadRequest)
			return
		}
		if err := svc.UnblockUser(r.Context(), caller.ID, targetID); err != nil {
			log.Printf("unblockUser: %v", err)
			jsonError(w, "failed to unblock user", http.StatusInternalServerError)
			return
		}
		jsonOK(w, map[string]string{"message": "user unblocked"})
	}
}

func handleListSessions(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		token := extractToken(r)
		list, err := svc.ListSessions(r.Context(), caller.ID, token)
		if err != nil {
			log.Printf("listSessions: %v", err)
			jsonError(w, "failed to list sessions", http.StatusInternalServerError)
			return
		}
		if list == nil {
			list = []auth.SessionInfo{}
		}
		jsonOK(w, list)
	}
}

func handleRevokeSession(svc *auth.Service) http.HandlerFunc {
	return handleRevokeSessionWithHub(svc, nil, nil)
}

func handleRevokeSessionWithHub(svc *auth.Service, hub *messaging.Hub, ticketStore *messaging.TicketStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		sessionID, err := uuid.Parse(chi.URLParam(r, "sessionID"))
		if err != nil {
			jsonError(w, "invalid session ID", http.StatusBadRequest)
			return
		}
		if err := svc.RevokeSessionByID(r.Context(), caller.ID, sessionID); err != nil {
			log.Printf("revokeSession: %v", err)
			jsonError(w, "failed to revoke session", http.StatusInternalServerError)
			return
		}
		if ticketStore != nil {
			ticketStore.RevokeTicketsForSession(sessionID)
		}
		if hub != nil {
			hub.DisconnectSession(sessionID)
		}
		jsonOK(w, map[string]string{"message": "session revoked"})
	}
}

// ─── Messaging handlers ───────────────────────────────────────────────────────

func handleListConversations(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convs, err := svc.ListConversations(r.Context(), caller.ID)
		if err != nil {
			log.Printf("listConversations: %v", err)
			jsonError(w, "failed to list conversations", http.StatusInternalServerError)
			return
		}
		if convs == nil {
			convs = []messaging.Conversation{}
		}
		jsonOK(w, convs)
	}
}

func handleGetOrCreateConversation(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		var in struct {
			UserID string `json:"user_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		otherID, err := uuid.Parse(in.UserID)
		if err != nil {
			jsonError(w, "invalid user_id", http.StatusBadRequest)
			return
		}
		if otherID == caller.ID {
			jsonError(w, "cannot start a conversation with yourself", http.StatusBadRequest)
			return
		}

		conv, err := svc.GetOrCreateConversation(r.Context(), caller.ID, otherID)
		if err != nil {
			log.Printf("getOrCreateConversation: %v", err)
			jsonError(w, "failed to create conversation", http.StatusInternalServerError)
			return
		}
		jsonOK(w, conv)
	}
}

func handleGetMessages(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}

		limit := 50
		if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
			if parsed, err := strconv.Atoi(limitStr); err == nil {
				if parsed < 1 {
					limit = 1
				} else if parsed > 100 {
					limit = 100
				} else {
					limit = parsed
				}
			}
		}

		var before *time.Time
		if beforeStr := r.URL.Query().Get("before"); beforeStr != "" {
			t, err := time.Parse(time.RFC3339Nano, beforeStr)
			if err != nil {
				t, err = time.Parse(time.RFC3339, beforeStr)
			}
			if err != nil {
				jsonError(w, "invalid before cursor; expected RFC3339 timestamp", http.StatusBadRequest)
				return
			}
			before = &t
		}

		// Optional secondary cursor for stable keyset pagination over ties with the same created_at.
		var beforeID *uuid.UUID
		if beforeIDStr := r.URL.Query().Get("before_id"); beforeIDStr != "" {
			parsed, err := uuid.Parse(beforeIDStr)
			if err != nil {
				jsonError(w, "invalid before_id cursor; expected UUID", http.StatusBadRequest)
				return
			}
			beforeID = &parsed
		}

		msgs, err := svc.GetMessages(r.Context(), caller.ID, convID, limit, before, beforeID)
		if err != nil {
			switch {
			case errors.Is(err, messaging.ErrUserBlocked):
				jsonError(w, "cannot message a blocked user", http.StatusForbidden)
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			default:
				log.Printf("getMessages: %v", err)
				jsonError(w, "failed to get messages", http.StatusInternalServerError)
			}
			return
		}
		if msgs == nil {
			msgs = []messaging.Message{}
		}
		jsonOK(w, msgs)
	}
}

func handleSendMessage(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}

		var in struct {
			IsEncrypted         bool        `json:"is_encrypted"`
			Ciphertext          string      `json:"ciphertext"`
			EphemeralKey        string      `json:"ephemeral_key"`
			Nonce               string      `json:"nonce"`
			ReplyToID           *uuid.UUID  `json:"reply_to_id,omitempty"`
			IsViewOnce          bool        `json:"is_view_once,omitempty"`
			IsForwarded         bool        `json:"is_forwarded,omitempty"`
			ForwardedFromSender string      `json:"forwarded_from_sender,omitempty"`
			AttachmentFileIDs   []uuid.UUID `json:"attachment_file_ids,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if !in.IsEncrypted || in.Ciphertext == "" {
			jsonError(w, "unencrypted messages are not permitted; e2ee required", http.StatusBadRequest)
			return
		}

		msg, err := svc.SendMessage(r.Context(), caller.ID, convID, messaging.SendMessageInput{
			IsEncrypted:         in.IsEncrypted,
			Ciphertext:          in.Ciphertext,
			EphemeralKey:        in.EphemeralKey,
			Nonce:               in.Nonce,
			ReplyToID:           in.ReplyToID,
			IsViewOnce:          in.IsViewOnce,
			IsForwarded:         in.IsForwarded,
			ForwardedFromSender: in.ForwardedFromSender,
			AttachmentFileIDs:   in.AttachmentFileIDs,
		})
		if err != nil {
			switch {
			case errors.Is(err, messaging.ErrUserBlocked):
				jsonError(w, "cannot message a blocked user", http.StatusForbidden)
			case errors.Is(err, messaging.ErrConversationNotFound):
				jsonError(w, "conversation not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			case errors.Is(err, messaging.ErrViewOnceCannotForward):
				jsonError(w, err.Error(), http.StatusForbidden)
			case errors.Is(err, messaging.ErrUnencryptedNotAllowed),
				errors.Is(err, messaging.ErrInvalidCiphertext),
				errors.Is(err, messaging.ErrInvalidEphemeralKey),
				errors.Is(err, messaging.ErrInvalidNonce),
				errors.Is(err, messaging.ErrInvalidViewOnceAttachment),
				errors.Is(err, messaging.ErrInvalidReply),
				errors.Is(err, messaging.ErrAttachmentUnavailable):
				jsonError(w, err.Error(), http.StatusBadRequest)
			default:
				log.Printf("sendMessage: %v", err)
				jsonError(w, "failed to send message", http.StatusInternalServerError)
			}
			return
		}
		w.WriteHeader(http.StatusCreated)
		jsonOK(w, msg)
	}
}

func handleUploadPrekeys(svc *crypto.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		var in crypto.UploadPrekeysInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if in.IdentityPublicKey == "" || in.IdentitySigningKey == "" || in.SignedPrekeyPublic == "" || in.SignedPrekeySig == "" {
			jsonError(w, "identity_public_key, identity_signing_key, signed_prekey_public, and signed_prekey_sig are required", http.StatusBadRequest)
			return
		}
		if err := svc.UploadPrekeys(r.Context(), caller.ID, in); err != nil {
			switch {
			case errors.Is(err, crypto.ErrIdentityMismatch):
				jsonError(w, err.Error(), http.StatusConflict)
			case errors.Is(err, crypto.ErrInvalidPrekeys),
				errors.Is(err, crypto.ErrInvalidKeyEncoding),
				errors.Is(err, crypto.ErrTooManyOneTimeKeys):
				jsonError(w, err.Error(), http.StatusBadRequest)
			default:
				log.Printf("uploadPrekeys: %v", err)
				jsonError(w, "failed to store prekeys", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "ok"})
	}
}

func handleGetIdentityStatus(svc *crypto.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		if caller == nil {
			jsonError(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		status, err := svc.GetIdentityStatus(r.Context(), caller.ID)
		if err != nil {
			log.Printf("getIdentityStatus: %v", err)
			jsonError(w, "failed to query identity status", http.StatusInternalServerError)
			return
		}
		jsonOK(w, status)
	}
}

func handleGetKeyVault(svc *crypto.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		if caller == nil {
			jsonError(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		vault, err := svc.GetKeyVault(r.Context(), caller.ID)
		if err != nil {
			log.Printf("getKeyVault: %v", err)
			jsonError(w, "failed to get key vault", http.StatusInternalServerError)
			return
		}
		jsonOK(w, vault)
	}
}

func handleSaveKeyVault(svc *crypto.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		if caller == nil {
			jsonError(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var in crypto.SaveVaultInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if err := svc.SaveKeyVault(r.Context(), caller.ID, in); err != nil {
			switch {
			case errors.Is(err, crypto.ErrVaultVersionConflict):
				jsonError(w, err.Error(), http.StatusConflict)
			case errors.Is(err, crypto.ErrIdentityMismatch):
				jsonError(w, err.Error(), http.StatusForbidden)
			case errors.Is(err, crypto.ErrInvalidPrekeys), errors.Is(err, crypto.ErrInvalidKeyEncoding):
				jsonError(w, err.Error(), http.StatusBadRequest)
			default:
				log.Printf("saveKeyVault: %v", err)
				jsonError(w, "failed to save key vault", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "vault_saved"})
	}
}

func handleReplaceIdentity(cryptoSvc *crypto.Service, authSvc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		if caller == nil {
			jsonError(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var in crypto.UploadPrekeysInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if in.Password == "" {
			jsonError(w, "account password is required for identity replacement", http.StatusUnauthorized)
			return
		}
		if err := authSvc.VerifyUserPassword(r.Context(), caller.ID, in.Password); err != nil {
			jsonError(w, "password verification failed: incorrect password", http.StatusUnauthorized)
			return
		}
		if in.IdentityPublicKey == "" || in.IdentitySigningKey == "" || in.SignedPrekeyPublic == "" || in.SignedPrekeySig == "" {
			jsonError(w, "identity_public_key, identity_signing_key, signed_prekey_public, and signed_prekey_sig are required", http.StatusBadRequest)
			return
		}
		if err := cryptoSvc.ReplaceIdentity(r.Context(), caller.ID, in); err != nil {
			switch {
			case errors.Is(err, crypto.ErrInvalidPrekeys),
				errors.Is(err, crypto.ErrInvalidKeyEncoding),
				errors.Is(err, crypto.ErrTooManyOneTimeKeys):
				jsonError(w, err.Error(), http.StatusBadRequest)
			default:
				log.Printf("replaceIdentity: %v", err)
				jsonError(w, "failed to replace identity keys", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "identity_replaced"})
	}
}

// handleGetPrekeyBundle is strictly read-only and idempotent (RFC 9110); it never consumes OTPKs.
func handleGetPrekeyBundle(svc *crypto.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetUserID, err := uuid.Parse(chi.URLParam(r, "userID"))
		if err != nil {
			jsonError(w, "invalid user ID", http.StatusBadRequest)
			return
		}
		callerID := uuid.Nil
		if caller := middleware.UserFromContext(r.Context()); caller != nil {
			callerID = caller.ID
		}
		bundle, err := svc.GetPrekeyBundleForCaller(r.Context(), callerID, targetUserID, false)
		if err != nil {
			switch {
			case errors.Is(err, crypto.ErrBundleNotFound):
				jsonError(w, "prekey bundle not found for user", http.StatusNotFound)
			case errors.Is(err, crypto.ErrPrekeyAccessDenied):
				jsonError(w, "cannot fetch prekeys for blocked user", http.StatusForbidden)
			default:
				log.Printf("getPrekeyBundle: %v", err)
				jsonError(w, "failed to fetch prekeys", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, bundle)
	}
}

// handleClaimPrekeyBundle explicitly consumes a single one-time prekey over CSRF-protected POST.
func handleClaimPrekeyBundle(svc *crypto.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		if caller == nil {
			jsonError(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		targetUserID, err := uuid.Parse(chi.URLParam(r, "userID"))
		if err != nil {
			jsonError(w, "invalid user ID", http.StatusBadRequest)
			return
		}
		bundle, err := svc.ClaimPrekeyBundle(r.Context(), caller.ID, targetUserID)
		if err != nil {
			switch {
			case errors.Is(err, crypto.ErrBundleNotFound):
				jsonError(w, "prekey bundle not found for user", http.StatusNotFound)
			case errors.Is(err, crypto.ErrPrekeyAccessDenied):
				jsonError(w, "cannot claim prekeys for blocked user", http.StatusForbidden)
			default:
				log.Printf("claimPrekeyBundle: %v", err)
				jsonError(w, "failed to claim prekeys", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, bundle)
	}
}

func handleMarkRead(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}

		if err := svc.MarkRead(r.Context(), caller.ID, convID); err != nil {
			switch {
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			default:
				log.Printf("markRead: %v", err)
				jsonError(w, "failed to mark read", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "ok"})
	}
}

func handleDeleteConversation(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		if caller == nil {
			jsonError(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}

		if err := svc.DeleteConversation(r.Context(), caller.ID, convID); err != nil {
			switch {
			case errors.Is(err, messaging.ErrConversationNotFound):
				jsonError(w, "conversation not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrNotParticipant), errors.Is(err, messaging.ErrCannotDelete):
				jsonError(w, "forbidden: cannot delete conversation", http.StatusForbidden)
			default:
				log.Printf("deleteConversation: %v", err)
				jsonError(w, "failed to delete conversation", http.StatusInternalServerError)
			}
			return
		}

		jsonOK(w, map[string]any{"status": "deleted", "conversation_id": convID})
	}
}

func handleCreateGroupConversation(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		var in struct {
			Title          string   `json:"title"`
			Description    string   `json:"description"`
			AvatarFileID   *string  `json:"avatar_file_id"`
			IsPublic       bool     `json:"is_public"`
			ParticipantIDs []string `json:"participant_ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		title := strings.TrimSpace(in.Title)
		if title == "" {
			jsonError(w, "group title is required", http.StatusBadRequest)
			return
		}
		var pIDs []uuid.UUID
		for _, idStr := range in.ParticipantIDs {
			uid, err := uuid.Parse(idStr)
			if err != nil {
				jsonError(w, "invalid participant ID", http.StatusBadRequest)
				return
			}
			if uid != caller.ID {
				pIDs = append(pIDs, uid)
			}
		}
		if !in.IsPublic && len(pIDs) == 0 {
			jsonError(w, "at least one other participant is required", http.StatusBadRequest)
			return
		}

		var avatarUUID *uuid.UUID
		if in.AvatarFileID != nil && strings.TrimSpace(*in.AvatarFileID) != "" {
			parsed, err := uuid.Parse(strings.TrimSpace(*in.AvatarFileID))
			if err != nil {
				jsonError(w, "invalid avatar file ID", http.StatusBadRequest)
				return
			}
			avatarUUID = &parsed
		}

		conv, err := svc.CreateGroupConversationWithDetails(r.Context(), caller.ID, title, in.Description, avatarUUID, in.IsPublic, pIDs)
		if err != nil {
			log.Printf("createGroupConversation: %v", err)
			if errors.Is(err, messaging.ErrInvalidGroupAvatar) {
				jsonError(w, err.Error(), http.StatusBadRequest)
				return
			}
			if strings.Contains(err.Error(), "participant") || strings.Contains(err.Error(), "title") {
				jsonError(w, err.Error(), http.StatusBadRequest)
				return
			}
			jsonError(w, "failed to create group conversation", http.StatusInternalServerError)
			return
		}
		jsonStatus(w, http.StatusCreated, conv)
	}
}

func handleGetGroupMembers(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		members, err := svc.GetGroupMembers(r.Context(), convID, caller.ID)
		if err != nil {
			switch {
			case errors.Is(err, messaging.ErrConversationNotFound):
				jsonError(w, "conversation not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			case errors.Is(err, messaging.ErrNotGroup):
				jsonError(w, "not a group conversation", http.StatusBadRequest)
			default:
				log.Printf("getGroupMembers: %v", err)
				jsonError(w, "failed to retrieve group members", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, members)
	}
}

func handleAddGroupMembers(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		var in struct {
			UserIDs []string `json:"user_ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		var uids []uuid.UUID
		for _, raw := range in.UserIDs {
			parsed, err := uuid.Parse(strings.TrimSpace(raw))
			if err != nil {
				jsonError(w, "invalid user ID in user_ids", http.StatusBadRequest)
				return
			}
			uids = append(uids, parsed)
		}
		if len(uids) == 0 {
			jsonError(w, "at least one valid user ID is required", http.StatusBadRequest)
			return
		}
		added, err := svc.AddParticipantsToGroup(r.Context(), convID, caller.ID, uids)
		if err != nil {
			switch {
			case errors.Is(err, messaging.ErrConversationNotFound):
				jsonError(w, "conversation not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrNotGroup):
				jsonError(w, "not a group conversation", http.StatusBadRequest)
			case errors.Is(err, messaging.ErrUnauthorizedAction):
				jsonError(w, "insufficient permissions: only group admins can add members", http.StatusForbidden)
			case errors.Is(err, messaging.ErrGroupFull):
				jsonError(w, "group has reached maximum member capacity", http.StatusBadRequest)
			default:
				log.Printf("addGroupMembers: %v", err)
				jsonError(w, "failed to add members", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, added)
	}
}

func handleRemoveGroupMember(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		targetUserID, err := uuid.Parse(chi.URLParam(r, "targetUserID"))
		if err != nil {
			jsonError(w, "invalid target user ID", http.StatusBadRequest)
			return
		}
		if err := svc.RemoveParticipantFromGroup(r.Context(), convID, caller.ID, targetUserID); err != nil {
			switch {
			case errors.Is(err, messaging.ErrCannotRemoveOwner):
				jsonError(w, "group owner cannot be removed", http.StatusBadRequest)
			case errors.Is(err, messaging.ErrUnauthorizedAction):
				jsonError(w, "insufficient permissions to remove this participant", http.StatusForbidden)
			default:
				log.Printf("removeGroupMember: %v", err)
				jsonError(w, "failed to remove member", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "removed"})
	}
}

func handleUpdateGroupMemberRole(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		targetUserID, err := uuid.Parse(chi.URLParam(r, "targetUserID"))
		if err != nil {
			jsonError(w, "invalid target user ID", http.StatusBadRequest)
			return
		}
		var in struct {
			Role string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if err := svc.UpdateParticipantRole(r.Context(), convID, caller.ID, targetUserID, in.Role); err != nil {
			switch {
			case errors.Is(err, messaging.ErrUnauthorizedAction):
				jsonError(w, "only the group owner can update participant roles", http.StatusForbidden)
			case errors.Is(err, messaging.ErrInvalidRole):
				jsonError(w, "invalid role specified", http.StatusBadRequest)
			default:
				log.Printf("updateGroupMemberRole: %v", err)
				jsonError(w, "failed to update role", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "updated"})
	}
}

func handleLeaveGroup(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		if err := svc.LeaveGroup(r.Context(), convID, caller.ID); err != nil {
			switch {
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			default:
				log.Printf("leaveGroup: %v", err)
				jsonError(w, "failed to leave group", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "left"})
	}
}

func handleUpdateGroupMetadata(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		var in struct {
			Title        *string `json:"title"`
			Description  *string `json:"description"`
			AvatarFileID *string `json:"avatar_file_id"`
			IsPublic     *bool   `json:"is_public"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		var avatarUUID *uuid.UUID
		if in.AvatarFileID != nil && strings.TrimSpace(*in.AvatarFileID) != "" {
			parsed, err := uuid.Parse(strings.TrimSpace(*in.AvatarFileID))
			if err != nil {
				jsonError(w, "invalid avatar file ID", http.StatusBadRequest)
				return
			}
			avatarUUID = &parsed
		}
		conv, err := svc.UpdateGroupMetadata(r.Context(), convID, caller.ID, in.Title, in.Description, avatarUUID, in.IsPublic)
		if err != nil {
			switch {
			case errors.Is(err, messaging.ErrUnauthorizedAction):
				jsonError(w, "insufficient permissions to edit group settings", http.StatusForbidden)
			case errors.Is(err, messaging.ErrInvalidGroupAvatar):
				jsonError(w, err.Error(), http.StatusBadRequest)
			case errors.Is(err, messaging.ErrConversationNotFound):
				jsonError(w, "conversation not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrNotGroup):
				jsonError(w, "not a group conversation", http.StatusBadRequest)
			default:
				log.Printf("updateGroupMetadata: %v", err)
				jsonError(w, "failed to update group metadata", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, conv)
	}
}

func handleJoinPublicGroup(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		conv, err := svc.JoinPublicGroup(r.Context(), convID, caller.ID)
		if err != nil {
			switch {
			case errors.Is(err, messaging.ErrGroupFull):
				jsonError(w, "group has reached maximum capacity", http.StatusBadRequest)
			case errors.Is(err, messaging.ErrUserBlocked):
				jsonError(w, "unable to join: blocked relationship", http.StatusForbidden)
			default:
				log.Printf("joinPublicGroup: %v", err)
				jsonError(w, "failed to join public group", http.StatusBadRequest)
			}
			return
		}
		jsonOK(w, conv)
	}
}

func handleGetDiscoverPeople(svc *discover.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		people, err := svc.GetDiscoverPeople(r.Context(), caller.ID, limit, offset)
		if err != nil {
			log.Printf("getDiscoverPeople: %v", err)
			jsonError(w, "failed to load recommendations", http.StatusInternalServerError)
			return
		}
		if people == nil {
			people = []discover.DiscoverPerson{}
		}
		jsonOK(w, people)
	}
}

func handleGetDiscoverGroups(svc *discover.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		groups, err := svc.GetDiscoverGroups(r.Context(), caller.ID, limit, offset)
		if err != nil {
			log.Printf("getDiscoverGroups: %v", err)
			jsonError(w, "failed to load discoverable groups", http.StatusInternalServerError)
			return
		}
		if groups == nil {
			groups = []discover.DiscoverGroup{}
		}
		jsonOK(w, groups)
	}
}

func handleSearchDiscover(svc *discover.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		q := r.URL.Query().Get("q")
		cat := r.URL.Query().Get("category")
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		results, err := svc.SearchAll(r.Context(), caller.ID, q, cat, limit, offset)
		if err != nil {
			log.Printf("searchDiscover: %v", err)
			jsonError(w, "search failed", http.StatusInternalServerError)
			return
		}
		jsonOK(w, results)
	}
}

func handleHideRecommendation(svc *discover.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		var in struct {
			TargetUserID string `json:"target_user_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		targetID, err := uuid.Parse(in.TargetUserID)
		if err != nil {
			jsonError(w, "invalid target user ID", http.StatusBadRequest)
			return
		}
		if err := svc.HideRecommendation(r.Context(), caller.ID, targetID); err != nil {
			log.Printf("hideRecommendation: %v", err)
			jsonError(w, "failed to hide recommendation", http.StatusInternalServerError)
			return
		}
		jsonOK(w, map[string]string{"status": "hidden"})
	}
}

func handleReport(svc *discover.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		var in struct {
			TargetUserID   *string `json:"target_user_id"`
			ConversationID *string `json:"conversation_id"`
			Reason         string  `json:"reason"`
			Details        string  `json:"details"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		var targetUID, convUID *uuid.UUID
		if in.TargetUserID != nil && strings.TrimSpace(*in.TargetUserID) != "" {
			parsed, err := uuid.Parse(strings.TrimSpace(*in.TargetUserID))
			if err != nil {
				jsonError(w, "invalid target user ID", http.StatusBadRequest)
				return
			}
			targetUID = &parsed
		}
		if in.ConversationID != nil && strings.TrimSpace(*in.ConversationID) != "" {
			parsed, err := uuid.Parse(strings.TrimSpace(*in.ConversationID))
			if err != nil {
				jsonError(w, "invalid conversation ID", http.StatusBadRequest)
				return
			}
			convUID = &parsed
		}
		if err := svc.Report(r.Context(), caller.ID, targetUID, convUID, in.Reason, in.Details); err != nil {
			switch {
			case errors.Is(err, discover.ErrInvalidReport):
				jsonError(w, "report reason is required", http.StatusBadRequest)
			default:
				log.Printf("report: %v", err)
				jsonError(w, "failed to submit report", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "reported"})
	}
}

func handleGetDiscoverPreferences(svc *discover.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		prefs, err := svc.GetPreferences(r.Context(), caller.ID)
		if err != nil {
			log.Printf("getDiscoverPreferences: %v", err)
			jsonError(w, "failed to retrieve preferences", http.StatusInternalServerError)
			return
		}
		jsonOK(w, prefs)
	}
}

func handleUpdateDiscoverPreferences(svc *discover.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		var in struct {
			IsDiscoverable *bool     `json:"is_discoverable"`
			Interests      *[]string `json:"interests"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		prefs, err := svc.UpdatePreferences(r.Context(), caller.ID, in.IsDiscoverable, in.Interests)
		if err != nil {
			log.Printf("updateDiscoverPreferences: %v", err)
			jsonError(w, "failed to update preferences", http.StatusInternalServerError)
			return
		}
		jsonOK(w, prefs)
	}
}

func handleSetConversationArchived(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}

		var in struct {
			Archived *bool `json:"archived"`
		}
		if r.Body != nil {
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
				jsonError(w, "invalid request body", http.StatusBadRequest)
				return
			}
		}
		archived := true
		if in.Archived != nil {
			archived = *in.Archived
		}

		if err := svc.SetConversationArchived(r.Context(), caller.ID, convID, archived); err != nil {
			switch {
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			default:
				log.Printf("setConversationArchived: %v", err)
				jsonError(w, "failed to update archive state", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]any{"status": "ok", "archived": archived})
	}
}

func handleUpdateConversationSettings(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}

		var in struct {
			DisappearingDuration int `json:"disappearing_duration"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if in.DisappearingDuration < 0 {
			in.DisappearingDuration = 0
		}

		if err := svc.SetDisappearingDuration(r.Context(), caller.ID, convID, in.DisappearingDuration); err != nil {
			switch {
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			case errors.Is(err, messaging.ErrUnauthorizedAction):
				jsonError(w, "only group admins can update conversation settings", http.StatusForbidden)
			default:
				log.Printf("updateConversationSettings: %v", err)
				jsonError(w, "failed to update conversation settings", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]any{"status": "ok", "disappearing_duration": in.DisappearingDuration})
	}
}

func handleGetPinnedMessages(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}

		pins, err := svc.GetPinnedMessages(r.Context(), caller.ID, convID)
		if err != nil {
			switch {
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			default:
				log.Printf("getPinnedMessages: %v", err)
				jsonError(w, "failed to get pinned messages", http.StatusInternalServerError)
			}
			return
		}
		if pins == nil {
			pins = []messaging.Message{}
		}
		jsonOK(w, pins)
	}
}

func handleEditMessage(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		msgID, err := uuid.Parse(chi.URLParam(r, "msgID"))
		if err != nil {
			jsonError(w, "invalid message ID", http.StatusBadRequest)
			return
		}

		var in struct {
			Ciphertext        string      `json:"ciphertext"`
			EphemeralKey      string      `json:"ephemeral_key"`
			Nonce             string      `json:"nonce"`
			AttachmentFileIDs []uuid.UUID `json:"attachment_file_ids"`
			IsViewOnce        bool        `json:"is_view_once"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if in.Ciphertext == "" {
			jsonError(w, "ciphertext is required", http.StatusBadRequest)
			return
		}

		msg, err := svc.EditMessage(r.Context(), caller.ID, convID, msgID, messaging.SendMessageInput{
			IsEncrypted:       true,
			Ciphertext:        in.Ciphertext,
			EphemeralKey:      in.EphemeralKey,
			Nonce:             in.Nonce,
			IsViewOnce:        in.IsViewOnce,
			AttachmentFileIDs: in.AttachmentFileIDs,
		})
		if err != nil {
			switch {
			case errors.Is(err, messaging.ErrConversationNotFound):
				jsonError(w, "conversation not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrMessageNotFound):
				jsonError(w, "message not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrUserBlocked):
				jsonError(w, "cannot message a blocked user", http.StatusForbidden)
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			case errors.Is(err, messaging.ErrCannotEdit):
				jsonError(w, "only the sender can edit this message", http.StatusForbidden)
			case errors.Is(err, messaging.ErrViewOnceCannotForward),
				errors.Is(err, messaging.ErrCannotEditViewOnce):
				jsonError(w, err.Error(), http.StatusForbidden)
			case errors.Is(err, messaging.ErrMessageDeleted):
				jsonError(w, err.Error(), http.StatusConflict)
			case errors.Is(err, messaging.ErrMessageExpired):
				jsonError(w, err.Error(), http.StatusGone)
			case errors.Is(err, messaging.ErrUnencryptedNotAllowed),
				errors.Is(err, messaging.ErrInvalidCiphertext),
				errors.Is(err, messaging.ErrInvalidEphemeralKey),
				errors.Is(err, messaging.ErrInvalidNonce),
				errors.Is(err, messaging.ErrInvalidViewOnceAttachment),
				errors.Is(err, messaging.ErrEditAttachmentsUnsupported):
				jsonError(w, err.Error(), http.StatusBadRequest)
			default:
				log.Printf("editMessage: %v", err)
				jsonError(w, "failed to edit message", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, msg)
	}
}

func handleDeleteMessage(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		msgID, err := uuid.Parse(chi.URLParam(r, "msgID"))
		if err != nil {
			jsonError(w, "invalid message ID", http.StatusBadRequest)
			return
		}

		scope := r.URL.Query().Get("scope")
		if scope != "everyone" {
			scope = "me"
		}

		if err := svc.DeleteMessage(r.Context(), caller.ID, convID, msgID, scope); err != nil {
			switch {
			case errors.Is(err, messaging.ErrConversationNotFound):
				jsonError(w, "conversation not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrMessageNotFound):
				jsonError(w, "message not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			case errors.Is(err, messaging.ErrCannotDelete):
				jsonError(w, "only the sender can delete this message for everyone", http.StatusForbidden)
			default:
				log.Printf("deleteMessage: %v", err)
				jsonError(w, "failed to delete message", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]any{"status": "deleted", "scope": scope})
	}
}

func handleAddReaction(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		msgID, err := uuid.Parse(chi.URLParam(r, "msgID"))
		if err != nil {
			jsonError(w, "invalid message ID", http.StatusBadRequest)
			return
		}

		var in struct {
			Reaction string `json:"reaction"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Reaction) == "" {
			jsonError(w, "valid reaction is required", http.StatusBadRequest)
			return
		}

		reaction := strings.TrimSpace(in.Reaction)
		if err := svc.AddReaction(r.Context(), caller.ID, convID, msgID, reaction); err != nil {
			switch {
			case errors.Is(err, messaging.ErrMessageNotFound):
				jsonError(w, "message not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			default:
				log.Printf("addReaction: %v", err)
				jsonError(w, "failed to add reaction", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "ok"})
	}
}

func handleRemoveReaction(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		msgID, err := uuid.Parse(chi.URLParam(r, "msgID"))
		if err != nil {
			jsonError(w, "invalid message ID", http.StatusBadRequest)
			return
		}

		reaction := r.URL.Query().Get("reaction")
		if reaction == "" && r.Body != nil {
			var in struct {
				Reaction string `json:"reaction"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
				jsonError(w, "invalid request body", http.StatusBadRequest)
				return
			}
			reaction = in.Reaction
		}
		reaction = strings.TrimSpace(reaction)
		if reaction == "" {
			jsonError(w, "reaction parameter is required", http.StatusBadRequest)
			return
		}

		if err := svc.RemoveReaction(r.Context(), caller.ID, convID, msgID, reaction); err != nil {
			switch {
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			default:
				log.Printf("removeReaction: %v", err)
				jsonError(w, "failed to remove reaction", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "ok"})
	}
}

func handlePinMessage(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		msgID, err := uuid.Parse(chi.URLParam(r, "msgID"))
		if err != nil {
			jsonError(w, "invalid message ID", http.StatusBadRequest)
			return
		}

		if err := svc.PinMessage(r.Context(), caller.ID, convID, msgID); err != nil {
			switch {
			case errors.Is(err, messaging.ErrMessageNotFound):
				jsonError(w, "message not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			default:
				log.Printf("pinMessage: %v", err)
				jsonError(w, "failed to pin message", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "pinned"})
	}
}

func handleUnpinMessage(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		convID, err := uuid.Parse(chi.URLParam(r, "convID"))
		if err != nil {
			jsonError(w, "invalid conversation ID", http.StatusBadRequest)
			return
		}
		msgID, err := uuid.Parse(chi.URLParam(r, "msgID"))
		if err != nil {
			jsonError(w, "invalid message ID", http.StatusBadRequest)
			return
		}

		if err := svc.UnpinMessage(r.Context(), caller.ID, convID, msgID); err != nil {
			switch {
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in this conversation", http.StatusForbidden)
			default:
				log.Printf("unpinMessage: %v", err)
				jsonError(w, "failed to unpin message", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "unpinned"})
	}
}

func handleListFolders(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		folders, err := svc.ListFolders(r.Context(), caller.ID)
		if err != nil {
			log.Printf("listFolders: %v", err)
			jsonError(w, "failed to list folders", http.StatusInternalServerError)
			return
		}
		if folders == nil {
			folders = []messaging.Folder{}
		}
		jsonOK(w, folders)
	}
}

func handleCreateFolder(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		var in struct {
			Name            string   `json:"name"`
			Icon            string   `json:"icon"`
			ConversationIDs []string `json:"conversation_ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(in.Name)
		if name == "" {
			jsonError(w, "folder name is required", http.StatusBadRequest)
			return
		}
		var convUUIDs []uuid.UUID
		for _, idStr := range in.ConversationIDs {
			id, err := uuid.Parse(strings.TrimSpace(idStr))
			if err != nil {
				jsonError(w, "invalid conversation ID in conversation_ids", http.StatusBadRequest)
				return
			}
			convUUIDs = append(convUUIDs, id)
		}

		f, err := svc.CreateFolder(r.Context(), caller.ID, name, in.Icon, convUUIDs)
		if err != nil {
			switch {
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in one or more conversations", http.StatusForbidden)
			default:
				log.Printf("createFolder: %v", err)
				jsonError(w, "failed to create folder", http.StatusInternalServerError)
			}
			return
		}
		jsonStatus(w, http.StatusCreated, f)
	}
}

func handleUpdateFolder(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		folderID, err := uuid.Parse(chi.URLParam(r, "folderID"))
		if err != nil {
			jsonError(w, "invalid folder ID", http.StatusBadRequest)
			return
		}
		var in struct {
			Name            string   `json:"name"`
			Icon            string   `json:"icon"`
			ConversationIDs []string `json:"conversation_ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(in.Name)
		if name == "" {
			jsonError(w, "folder name is required", http.StatusBadRequest)
			return
		}
		var convUUIDs []uuid.UUID
		for _, idStr := range in.ConversationIDs {
			id, err := uuid.Parse(strings.TrimSpace(idStr))
			if err != nil {
				jsonError(w, "invalid conversation ID in conversation_ids", http.StatusBadRequest)
				return
			}
			convUUIDs = append(convUUIDs, id)
		}

		f, err := svc.UpdateFolder(r.Context(), caller.ID, folderID, name, in.Icon, convUUIDs)
		if err != nil {
			switch {
			case errors.Is(err, messaging.ErrFolderNotFound):
				jsonError(w, "folder not found", http.StatusNotFound)
			case errors.Is(err, messaging.ErrNotParticipant):
				jsonError(w, "not a participant in one or more conversations", http.StatusForbidden)
			default:
				log.Printf("updateFolder: %v", err)
				jsonError(w, "failed to update folder", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, f)
	}
}

func handleDeleteFolder(svc *messaging.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		folderID, err := uuid.Parse(chi.URLParam(r, "folderID"))
		if err != nil {
			jsonError(w, "invalid folder ID", http.StatusBadRequest)
			return
		}

		if err := svc.DeleteFolder(r.Context(), caller.ID, folderID); err != nil {
			switch {
			case errors.Is(err, messaging.ErrFolderNotFound):
				jsonError(w, "folder not found", http.StatusNotFound)
			default:
				log.Printf("deleteFolder: %v", err)
				jsonError(w, "failed to delete folder", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "deleted"})
	}
}

func handleConsumeViewOnce(filesSvc *files.Service, messagingSvc *messaging.Service, hub *messaging.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		fileID, err := uuid.Parse(chi.URLParam(r, "fileID"))
		if err != nil {
			jsonError(w, "invalid file id", http.StatusBadRequest)
			return
		}

		rec, grant, err := filesSvc.ClaimViewOnceWithGrant(r.Context(), caller.ID, fileID)
		if err != nil {
			switch {
			case errors.Is(err, files.ErrFileNotFound):
				jsonError(w, "file not found", http.StatusNotFound)
			case errors.Is(err, files.ErrAccessDenied):
				jsonError(w, "access denied", http.StatusForbidden)
			case errors.Is(err, files.ErrViewOnceExpired):
				jsonError(w, "view-once media has already been viewed and expired", http.StatusGone)
			default:
				log.Printf("consumeViewOnce: %v", err)
				jsonError(w, "failed to consume view-once media", http.StatusInternalServerError)
			}
			return
		}

		if rec.ConversationID != nil && hub != nil {
			participants, _ := messagingSvc.GetConversationParticipants(r.Context(), *rec.ConversationID)
			if len(participants) > 0 {
				hub.SendToUsers(participants, messaging.Event{
					Type: messaging.EventViewOnceConsumed,
					Payload: map[string]any{
						"file_id":         rec.ID,
						"conversation_id": *rec.ConversationID,
						"consumed_by":     caller.ID,
					},
				})
			}
		}

		jsonOK(w, map[string]any{
			"status":         "consumed",
			"file_id":        rec.ID,
			"download_grant": grant,
			"expires_in":     60,
		})
	}
}

func handleDeleteFile(filesSvc *files.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		if caller == nil {
			jsonError(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fileID, err := uuid.Parse(chi.URLParam(r, "fileID"))
		if err != nil {
			jsonError(w, "invalid file id", http.StatusBadRequest)
			return
		}

		if err := filesSvc.DeleteFile(r.Context(), caller.ID, fileID); err != nil {
			switch {
			case errors.Is(err, files.ErrFileNotFound):
				jsonError(w, "file not found", http.StatusNotFound)
			case errors.Is(err, files.ErrAccessDenied):
				jsonError(w, "access denied", http.StatusForbidden)
			case errors.Is(err, files.ErrFileStillReferenced):
				jsonError(w, "file is actively referenced by messages or conversations", http.StatusConflict)
			default:
				log.Printf("deleteFile: %v", err)
				jsonError(w, "failed to delete file", http.StatusInternalServerError)
			}
			return
		}
		jsonOK(w, map[string]string{"status": "deleted"})
	}
}

// ─── File handlers ────────────────────────────────────────────────────────────

var uploadSemaphore = make(chan struct{}, 16) // max 16 concurrent file uploads

func handleUploadFile(filesSvc *files.Service, maxBytes int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case uploadSemaphore <- struct{}{}:
			defer func() { <-uploadSemaphore }()
		case <-r.Context().Done():
			jsonError(w, "upload request cancelled or timed out", http.StatusRequestTimeout)
			return
		}

		caller := middleware.UserFromContext(r.Context())

		// Limit request size
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes+1024*1024)
		maxMemory := int64(10 * 1024 * 1024)
		if maxMemory > maxBytes {
			maxMemory = maxBytes
		}
		if err := r.ParseMultipartForm(maxMemory); err != nil {
			jsonError(w, "file exceeds maximum allowed size or invalid form", http.StatusBadRequest)
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()

		file, header, err := r.FormFile("file")
		if err != nil {
			jsonError(w, "missing 'file' field in multipart form", http.StatusBadRequest)
			return
		}
		defer file.Close()

		var convID *uuid.UUID
		if convStr := strings.TrimSpace(r.FormValue("conversation_id")); convStr != "" {
			parsed, err := uuid.Parse(convStr)
			if err != nil {
				jsonError(w, "invalid conversation_id format", http.StatusBadRequest)
				return
			}
			convID = &parsed
		}

		isViewOnce := r.FormValue("is_view_once") == "true" || r.FormValue("is_view_once") == "1"

		record, err := filesSvc.UploadStream(r.Context(), caller.ID, convID, header.Filename, file, header.Size, "", isViewOnce, gdrive.CategoryAttachments)
		if err != nil {
			switch {
			case errors.Is(err, files.ErrFileTooLarge):
				jsonError(w, "file exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
			case errors.Is(err, files.ErrInvalidFileType):
				jsonError(w, err.Error(), http.StatusUnsupportedMediaType)
			case errors.Is(err, files.ErrStorageDisabled):
				jsonError(w, "file storage is not configured", http.StatusServiceUnavailable)
			case errors.Is(err, files.ErrAccessDenied):
				jsonError(w, "access denied to conversation", http.StatusForbidden)
			default:
				log.Printf("uploadFile: %v", err)
				jsonError(w, "failed to upload file", http.StatusInternalServerError)
			}
			return
		}

		jsonStatus(w, http.StatusCreated, map[string]any{
			"id":            record.ID,
			"original_name": record.OriginalName,
			"mime_type":     record.MimeType,
			"size_bytes":    record.SizeBytes,
			"is_view_once":  record.IsViewOnce,
			"created_at":    record.CreatedAt,
			"url":           fmt.Sprintf("/api/v1/files/%s", record.ID),
		})
	}
}

var downloadSemaphore = make(chan struct{}, 16) // max 16 concurrent verified downloads

func handleGetFile(filesSvc *files.Service, messagingSvc *messaging.Service, hub *messaging.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case downloadSemaphore <- struct{}{}:
			defer func() { <-downloadSemaphore }()
		case <-r.Context().Done():
			jsonError(w, "download request cancelled or timed out", http.StatusRequestTimeout)
			return
		}

		caller := middleware.UserFromContext(r.Context())
		callerID := uuid.Nil
		if caller != nil {
			callerID = caller.ID
		}
		fileID, err := uuid.Parse(chi.URLParam(r, "fileID"))
		if err != nil {
			jsonError(w, "invalid file id", http.StatusBadRequest)
			return
		}

		// Fetch file metadata with strict access authorization and single-use view-once grant redemption.
		// Bare GET requests cannot download view-once media; callers must claim a single-use grant via
		// CSRF-protected POST /api/v1/files/{fileID}/consume and present it via X-Veza-View-Once-Grant.
		viewOnceGrant := strings.TrimSpace(r.Header.Get("X-Veza-View-Once-Grant"))
		record, err := filesSvc.GetRecordForDownload(r.Context(), callerID, fileID, viewOnceGrant)
		if err != nil {
			switch {
			case errors.Is(err, files.ErrFileNotFound):
				jsonError(w, "file not found", http.StatusNotFound)
			case errors.Is(err, files.ErrViewOnceClaimRequired):
				jsonError(w, "view-once media must be claimed via consume before download", http.StatusForbidden)
			case errors.Is(err, files.ErrAccessDenied):
				jsonError(w, "access denied", http.StatusForbidden)
			case errors.Is(err, files.ErrViewOnceExpired):
				jsonError(w, "view-once media has already been viewed and expired", http.StatusGone)
			default:
				log.Printf("getFile: %v", err)
				jsonError(w, "failed to retrieve file", http.StatusInternalServerError)
			}
			return
		}

		isPublicAsset := false
		if !record.IsViewOnce && record.ConversationID == nil && filesSvc.DB() != nil {
			// A standalone file is only publicly cacheable if it is the active avatar
			// of a user whose profile_photo_visibility is explicitly 'everyone',
			// or the active avatar of a public group.
			var isPublicAvatar bool
			if err := filesSvc.DB().QueryRowContext(r.Context(), `
				SELECT EXISTS(
					SELECT 1 FROM users u
					LEFT JOIN user_settings s ON s.user_id = u.id
					WHERE u.avatar_file_id = $1 AND COALESCE(s.profile_photo_visibility, 'everyone') = 'everyone'
				) OR EXISTS(
					SELECT 1 FROM conversations c
					WHERE c.avatar_file_id = $1 AND c.is_group = TRUE AND c.is_public = TRUE
				)
			`, record.ID).Scan(&isPublicAvatar); err != nil {
				log.Printf("getFile: check public asset status for %s: %v", record.ID, err)
				isPublicAsset = false
			} else {
				isPublicAsset = isPublicAvatar
			}
		}

		// Download and verify file integrity BEFORE committing HTTP 200 OK headers or body.
		vc, dlErr := filesSvc.PrepareVerifiedContent(r.Context(), record)
		if dlErr != nil {
			log.Printf("prepareFile %s: %v", record.ID, dlErr)
			switch {
			case errors.Is(dlErr, files.ErrFileNotFound):
				jsonError(w, "file content not found", http.StatusNotFound)
			case errors.Is(dlErr, files.ErrStorageDisabled):
				jsonError(w, "cloud storage is not configured", http.StatusServiceUnavailable)
			case errors.Is(dlErr, files.ErrChecksumMismatch):
				jsonError(w, "file failed integrity verification", http.StatusBadGateway)
			default:
				jsonError(w, "failed to retrieve file content", http.StatusBadGateway)
			}
			return
		}
		defer vc.Close()

		w.Header().Set("Content-Type", record.MimeType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		if vc.Size() >= 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(vc.Size(), 10))
		}

		isSafeInline := strings.HasPrefix(record.MimeType, "image/") ||
			strings.HasPrefix(record.MimeType, "audio/") ||
			strings.HasPrefix(record.MimeType, "video/") ||
			record.MimeType == "application/pdf"
		if isSafeInline && !strings.Contains(record.MimeType, "svg") && !strings.Contains(record.MimeType, "xml") && !strings.Contains(record.MimeType, "html") {
			w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", record.OriginalName))
		} else {
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", record.OriginalName))
		}

		if isPublicAsset {
			w.Header().Set("Cache-Control", "public, max-age=86400, stale-while-revalidate=3600")
		} else {
			// Confidential conversation media, contact-only avatars, or private files: strictly private
			w.Header().Set("Cache-Control", "private, no-cache, no-store, must-revalidate")
			w.Header().Add("Vary", "Cookie")
			w.Header().Add("Vary", "Authorization")
		}

		if _, err := io.Copy(w, vc); err != nil {
			log.Printf("streamFile %s: %v", record.ID, err)
		}
	}
}

func handleUploadAvatar(filesSvc *files.Service, authSvc *auth.Service, maxBytes int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case uploadSemaphore <- struct{}{}:
			defer func() { <-uploadSemaphore }()
		case <-r.Context().Done():
			jsonError(w, "upload request cancelled or timed out", http.StatusRequestTimeout)
			return
		}

		caller := middleware.UserFromContext(r.Context())

		const maxAvatarBytes = 5 * 1024 * 1024
		r.Body = http.MaxBytesReader(w, r.Body, maxAvatarBytes+1024*1024)
		if err := r.ParseMultipartForm(maxAvatarBytes); err != nil {
			jsonError(w, "avatar exceeds 5 MB limit or invalid form", http.StatusBadRequest)
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()

		file, header, err := r.FormFile("avatar")
		if err != nil {
			file, header, err = r.FormFile("file")
		}
		if err != nil {
			jsonError(w, "missing 'avatar' or 'file' field", http.StatusBadRequest)
			return
		}
		defer file.Close()

		content, err := io.ReadAll(io.LimitReader(file, maxAvatarBytes+1))
		if err != nil {
			jsonError(w, "failed to read avatar content", http.StatusInternalServerError)
			return
		}
		if len(content) > maxAvatarBytes {
			jsonError(w, "avatar exceeds 5 MB limit", http.StatusRequestEntityTooLarge)
			return
		}

		// Strict magic bytes validation for avatar
		mimeType, err := files.ValidateAvatarImage(content)
		if err != nil {
			jsonError(w, "avatar must be a valid image format (JPEG, PNG, WebP, GIF)", http.StatusUnsupportedMediaType)
			return
		}

		record, err := filesSvc.UploadWithMime(r.Context(), caller.ID, nil, header.Filename, content, mimeType)
		if err != nil {
			log.Printf("uploadAvatar: %v", err)
			jsonError(w, "failed to upload avatar", http.StatusInternalServerError)
			return
		}

		if err := filesSvc.SetAvatar(r.Context(), caller.ID, record.ID); err != nil {
			log.Printf("setAvatar: %v", err)
			jsonError(w, "failed to set user avatar", http.StatusInternalServerError)
			return
		}

		if authSvc != nil {
			authSvc.InvalidateUserCache(caller.ID)
		}

		avatarUrl := fmt.Sprintf("/api/v1/files/%s", record.ID)
		jsonOK(w, map[string]any{
			"avatar_id":  record.ID,
			"avatar_url": avatarUrl,
			"avatarUrl":  avatarUrl,
		})
	}
}

func handleStorageHealth(provider gdrive.StorageProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if provider == nil {
			jsonOK(w, map[string]any{
				"status":     "unconfigured",
				"provider":   "gdrive",
				"configured": false,
			})
			return
		}
		status, err := provider.HealthCheck(r.Context())
		if err != nil {
			log.Printf("storageHealth: %v", err)
			jsonError(w, "storage health check failed", http.StatusServiceUnavailable)
			return
		}
		statusStr := "ok"
		if status != nil && status.Status != "" {
			statusStr = status.Status
		}
		jsonOK(w, map[string]any{
			"status":     statusStr,
			"provider":   "gdrive",
			"configured": provider.IsConfigured(),
		})
	}
}

func handleExportChatArchive(filesSvc *files.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		param := chi.URLParam(r, "convID")
		if param == "" {
			param = chi.URLParam(r, "conversationID")
		}
		convID, err := uuid.Parse(param)
		if err != nil {
			jsonError(w, "invalid conversation id", http.StatusBadRequest)
			return
		}

		archiveMeta, err := filesSvc.ExportConversationArchive(r.Context(), caller.ID, convID)
		if err != nil {
			if errors.Is(err, files.ErrAccessDenied) {
				jsonError(w, "access denied", http.StatusForbidden)
				return
			}
			log.Printf("export archive: %v", err)
			jsonError(w, "failed to export chat archive", http.StatusInternalServerError)
			return
		}

		jsonOK(w, archiveMeta)
	}
}

// ─── WebSocket handlers ───────────────────────────────────────────────────────

func handleCreateWSTicket(ticketStore *messaging.TicketStore) http.HandlerFunc {
	return handleCreateWSTicketWithAuth(ticketStore, nil)
}

func handleCreateWSTicketWithAuth(ticketStore *messaging.TicketStore, authSvc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.UserFromContext(r.Context())
		if caller == nil {
			jsonError(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		sessionID := middleware.SessionIDFromContext(r.Context())
		sessionExpiresAt := middleware.SessionExpiresAtFromContext(r.Context())
		if authSvc != nil {
			if sessionID == uuid.Nil {
				if token := extractToken(r); token != "" {
					if _, sid, exp, err := authSvc.GetSessionDetails(r.Context(), token); err == nil {
						sessionID = sid
						sessionExpiresAt = exp
					} else {
						jsonError(w, "unauthorized", http.StatusUnauthorized)
						return
					}
				}
			}
			if sessionID == uuid.Nil {
				jsonError(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			active, exp, err := authSvc.IsSessionActive(r.Context(), caller.ID, sessionID)
			if err != nil || !active {
				jsonError(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if !exp.IsZero() {
				sessionExpiresAt = exp
			}
		}
		ticket, err := ticketStore.CreateSessionTicket(caller.ID, sessionID, sessionExpiresAt)
		if err != nil {
			if errors.Is(err, messaging.ErrTicketExpired) {
				jsonError(w, "session expired", http.StatusUnauthorized)
				return
			}
			log.Printf("createWSTicket: %v", err)
			jsonError(w, "failed to generate websocket ticket", http.StatusInternalServerError)
			return
		}
		jsonOK(w, map[string]any{
			"ticket":     ticket,
			"expires_in": 60,
		})
	}
}

func handleWebSocket(ticketStore *messaging.TicketStore, authSvc *auth.Service, hub *messaging.Hub, upgrader websocket.Upgrader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ticket := strings.TrimSpace(r.URL.Query().Get("ticket"))
		var userID uuid.UUID
		var sessionID uuid.UUID
		var sessionExpiresAt time.Time

		if ticket != "" {
			claims, err := ticketStore.ConsumeSessionTicket(ticket)
			if err != nil {
				switch {
				case errors.Is(err, messaging.ErrTicketExpired):
					jsonError(w, "websocket ticket expired", http.StatusUnauthorized)
				case errors.Is(err, messaging.ErrTicketReplayed):
					jsonError(w, "websocket ticket already consumed (replay prevented)", http.StatusUnauthorized)
				default:
					jsonError(w, "invalid websocket ticket", http.StatusUnauthorized)
				}
				return
			}
			userID = claims.UserID
			sessionID = claims.SessionID
			sessionExpiresAt = claims.SessionExpiresAt
			if authSvc != nil {
				active, exp, aErr := authSvc.IsSessionActive(r.Context(), userID, sessionID)
				if aErr != nil || !active {
					jsonError(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				if !exp.IsZero() {
					sessionExpiresAt = exp
				}
			}
		} else {
			// Bearer token support for non-browser clients (API / testing)
			token := extractToken(r)
			if token == "" {
				if r.URL.Query().Get("token") != "" {
					jsonError(w, "session token in query parameter is disallowed; use POST /api/v1/ws/ticket", http.StatusUnauthorized)
					return
				}
				jsonError(w, "missing authentication ticket", http.StatusUnauthorized)
				return
			}
			if authSvc == nil {
				jsonError(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			user, sid, exp, err := authSvc.GetSessionDetails(r.Context(), token)
			if err != nil {
				jsonError(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			userID = user.ID
			sessionID = sid
			sessionExpiresAt = exp
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			log.Printf("ws: upgrade error for %s: %v", userID, err)
			return
		}

		// Register the client and re-verify session activity post-registration to close upgrade-vs-revocation TOCTOU races.
		if authSvc != nil {
			messaging.NewSessionClientWithValidator(hub, userID, sessionID, sessionExpiresAt, conn, func(ctx context.Context, uid, sid uuid.UUID) (bool, error) {
				active, _, aErr := authSvc.IsSessionActive(ctx, uid, sid)
				return active, aErr
			})
			return
		}
		messaging.NewSessionClient(hub, userID, sessionID, sessionExpiresAt, conn)
	}
}

// ─── Response helpers ─────────────────────────────────────────────────────────

func jsonOK(w http.ResponseWriter, data any) {
	jsonStatus(w, http.StatusOK, data)
}

func jsonStatus(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("jsonOK encode: %v", err)
	}
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":%q}`, msg)
}

func jsonErrorWithCode(w http.ResponseWriter, msg string, code string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":%q,"code":%q}`, msg, code)
}

func isSecureRequest(r *http.Request, trustedProxies []string, isProd bool) bool {
	if isProd {
		return true
	}
	if r.TLS != nil {
		return true
	}
	host := middleware.OriginalPeerHost(r)
	if middleware.IsTrustedProxy(host, trustedProxies) {
		proto := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
		if proto == "https" {
			return true
		}
	}
	return false
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, cfg *config.Config, token string) {
	isSecure := isSecureRequest(r, cfg.TrustedProxies, cfg.IsProduction())
	http.SetCookie(w, &http.Cookie{
		Name:     "veza_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecure,
		MaxAge:   30 * 24 * 3600,
	})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request, cfg *config.Config) {
	isSecure := isSecureRequest(r, cfg.TrustedProxies, cfg.IsProduction())
	http.SetCookie(w, &http.Cookie{
		Name:     "veza_session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecure,
		MaxAge:   -1,
	})
}

func extractToken(r *http.Request) string {
	if cookie, err := r.Cookie("veza_session"); err == nil && strings.TrimSpace(cookie.Value) != "" {
		return strings.TrimSpace(cookie.Value)
	}
	h := r.Header.Get("Authorization")
	if len(h) > 7 && h[:7] == "Bearer " {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func userToMap(u *auth.User) map[string]any {
	if u == nil {
		return nil
	}
	m := map[string]any{
		"id":           u.ID,
		"username":     u.Username,
		"email":        u.Email,
		"display_name": u.DisplayName,
		"displayName":  u.DisplayName,
		"tagline":      u.Tagline,
		"birthday":     u.Birthday,
		"is_verified":  u.IsVerified,
		"isVerified":   u.IsVerified,
		"created_at":   u.CreatedAt,
	}
	if u.AvatarFileID != nil {
		url := fmt.Sprintf("/api/v1/files/%s", u.AvatarFileID.String())
		m["avatar_url"] = url
		m["avatarUrl"] = url
	}
	return m
}

func runMigrations(database *db.DB) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, err := database.RunMigrationsLocked(ctx, "", true)
	return err
}
