package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/crypto"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/messaging"
)

func main() {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://veza@/veza?host=/tmp&sslmode=disable"
	}

	database, err := db.Connect(dbURL)
	if err != nil {
		log.Fatalf("connect: %v", err)
	}
	defer database.Close()

	ctx := context.Background()
	if _, err := database.RunMigrationsLocked(ctx, "", true); err != nil {
		log.Fatalf("migrations: %v", err)
	}
	authSvc := auth.NewService(database, 10, 5)
	msgSvc := messaging.NewService(database, nil)

	// Helper to ensure an isolated verified user exists
	ensureUser := func(username, email, displayName, password string) *auth.User {
		var u auth.User
		err := database.QueryRowContext(ctx, `
			SELECT id, username, email, display_name, is_verified, created_at, updated_at
			FROM users WHERE username = $1
		`, username).Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.IsVerified, &u.CreatedAt, &u.UpdatedAt)
		if err == nil {
			log.Printf("User %s already exists (%s)", username, u.ID)
			return &u
		}

		user, otp, err := authSvc.Register(ctx, auth.RegisterInput{
			Username:    username,
			Email:       email,
			Password:    password,
			DisplayName: displayName,
		})
		if err != nil {
			log.Fatalf("Register %s: %v", username, err)
		}

		verifiedUser, _, err := authSvc.VerifyEmail(ctx, user.ID, otp)
		if err != nil {
			log.Fatalf("VerifyEmail %s: %v", username, err)
		}
		log.Printf("Created and verified user %s (%s)", username, verifiedUser.ID)
		return verifiedUser
	}

	alice := ensureUser("browser_alice", "browser_alice@veza.test", "Alice Browser", "Password123!")
	bob := ensureUser("browser_bob", "browser_bob@veza.test", "Bob Browser", "Password123!")
	charlie := ensureUser("browser_charlie", "browser_charlie@veza.test", "Charlie Browser", "Password123!")

	// Purge stale uploaded keys/vaults so browser_alice generates a fresh device identity on login,
	// and publish authentic E2EE identity & prekey bundles for non-browser recipient accounts.
	_, _ = database.ExecContext(ctx, "DELETE FROM user_keys WHERE user_id IN ($1, $2, $3)", alice.ID, bob.ID, charlie.ID)
	_, _ = database.ExecContext(ctx, "DELETE FROM one_time_prekeys WHERE user_id IN ($1, $2, $3)", alice.ID, bob.ID, charlie.ID)
	_, _ = database.ExecContext(ctx, "DELETE FROM key_vaults WHERE user_id IN ($1, $2, $3)", alice.ID, bob.ID, charlie.ID)

	cryptoSvc := crypto.NewService(database)
	publishRecipientKeys := func(label string, userID uuid.UUID) {
		idPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			log.Fatalf("generate identity key for %s: %v", label, err)
		}
		signPub, signPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatalf("generate signing key for %s: %v", label, err)
		}
		spkPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			log.Fatalf("generate signed prekey for %s: %v", label, err)
		}
		spkSig := ed25519.Sign(signPriv, spkPriv.PublicKey().Bytes())

		otpks := make([]string, 0, 10)
		for i := 0; i < 10; i++ {
			k, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				log.Fatalf("generate otpk[%d] for %s: %v", i, label, err)
			}
			otpks = append(otpks, base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()))
		}

		if err := cryptoSvc.UploadPrekeys(ctx, userID, crypto.UploadPrekeysInput{
			IdentityPublicKey:  base64.StdEncoding.EncodeToString(idPriv.PublicKey().Bytes()),
			IdentitySigningKey: base64.StdEncoding.EncodeToString(signPub),
			SignedPrekeyPublic: base64.StdEncoding.EncodeToString(spkPriv.PublicKey().Bytes()),
			SignedPrekeySig:    base64.StdEncoding.EncodeToString(spkSig),
			OneTimePrekeys:     otpks,
		}); err != nil {
			log.Fatalf("UploadPrekeys for %s: %v", label, err)
		}
		log.Printf("Published authentic E2EE prekey bundle (10 OTPKs) for %s (%s)", label, userID)
	}
	publishRecipientKeys("browser_bob", bob.ID)
	publishRecipientKeys("browser_charlie", charlie.ID)

	// 1. Conversation A: Alice <-> Bob
	convAB, err := msgSvc.GetOrCreateConversation(ctx, alice.ID, bob.ID)
	if err != nil {
		log.Fatalf("GetOrCreateConversation A-B: %v", err)
	}
	log.Printf("Conversation Alice-Bob: %s", convAB.ID)

	// 2. Conversation B: Alice <-> Charlie
	convAC, err := msgSvc.GetOrCreateConversation(ctx, alice.ID, charlie.ID)
	if err != nil {
		log.Fatalf("GetOrCreateConversation A-C: %v", err)
	}
	log.Printf("Conversation Alice-Charlie: %s", convAC.ID)

	// Check existing message count in Conv A
	var existingCount int
	err = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM messages WHERE conversation_id = $1", convAB.ID).Scan(&existingCount)
	if err != nil {
		log.Fatalf("Count messages: %v", err)
	}

	if existingCount < 210 {
		log.Printf("Seeding 210 messages into Conversation %s (current: %d)...", convAB.ID, existingCount)
		// Clean existing test messages in this specific test conversation if any partial seed
		if existingCount > 0 {
			_, _ = database.ExecContext(ctx, "DELETE FROM messages WHERE conversation_id = $1", convAB.ID)
		}

		baseTime := time.Now().Add(-300 * time.Second).Truncate(time.Millisecond)

		// Prepare identical timestamp anchors for scenario 7
		tieTimestamp50 := baseTime.Add(50 * time.Second)
		tieTimestamp100 := baseTime.Add(100 * time.Second)

		tx, err := database.BeginTx(ctx, nil)
		if err != nil {
			log.Fatalf("begin tx: %v", err)
		}
		defer tx.Rollback()

		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO messages (
				id, conversation_id, sender_id, recipient_id, body,
				is_encrypted, created_at
			) VALUES ($1, $2, $3, $4, $5, FALSE, $6)
		`)
		if err != nil {
			log.Fatalf("prepare: %v", err)
		}
		defer stmt.Close()

		for i := 1; i <= 210; i++ {
			msgID := uuid.New()
			var senderID, recipientID uuid.UUID
			if i%4 == 0 {
				senderID = alice.ID
				recipientID = bob.ID
			} else {
				senderID = bob.ID
				recipientID = alice.ID
			}

			body := fmt.Sprintf("Message #%03d from %s", i, func() string {
				if senderID == alice.ID {
					return "Alice"
				}
				return "Bob"
			}())

			var msgTime time.Time
			if i >= 50 && i <= 54 {
				// 5 messages sharing identical timestamp (scenario 7 verification)
				msgTime = tieTimestamp50
			} else if i >= 100 && i <= 102 {
				// 3 messages sharing identical timestamp
				msgTime = tieTimestamp100
			} else {
				msgTime = baseTime.Add(time.Duration(i) * time.Second)
			}

			_, err := stmt.ExecContext(ctx, msgID, convAB.ID, senderID, recipientID, body, msgTime)
			if err != nil {
				log.Fatalf("insert message %d: %v", i, err)
			}
		}

		if err := tx.Commit(); err != nil {
			log.Fatalf("commit tx: %v", err)
		}
		log.Printf("Successfully inserted 210 messages into Conversation %s", convAB.ID)
	} else {
		log.Printf("Conversation %s already has %d messages", convAB.ID, existingCount)
	}

	// Seed 5 messages into Alice-Charlie conversation for rapid switching tests
	var charlieMsgCount int
	_ = database.QueryRowContext(ctx, "SELECT COUNT(*) FROM messages WHERE conversation_id = $1", convAC.ID).Scan(&charlieMsgCount)
	if charlieMsgCount < 5 {
		for i := 1; i <= 5; i++ {
			_, _ = database.ExecContext(ctx, `
				INSERT INTO messages (id, conversation_id, sender_id, recipient_id, body, is_encrypted, created_at)
				VALUES ($1, $2, $3, $4, $5, FALSE, $6)
			`, uuid.New(), convAC.ID, charlie.ID, alice.ID, fmt.Sprintf("Hello Alice from Charlie #%d", i), time.Now().Add(-time.Duration(10-i)*time.Second))
		}
		log.Printf("Seeded 5 messages into Charlie conversation %s", convAC.ID)
	}

	fmt.Println("SEED_COMPLETE")
}
