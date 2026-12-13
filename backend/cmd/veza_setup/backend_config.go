package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/rythnx/Veza/backend/internal/db"
)

// RunBackendConfigWizard interactively configures backend environment settings.
func RunBackendConfigWizard(reader *bufio.Reader, envPath string, kv map[string]string) error {
	PrintSection("Backend Application Configuration")
	fmt.Println("Configure core application parameters, database connection, and runtime environment.")
	fmt.Println()

	updates := make(map[string]string)

	// 1. Application Environment (development vs production)
	currentEnv := kv["ENV"]
	if currentEnv == "" {
		currentEnv = "development"
	}

	fmt.Println("Choose the runtime environment:")
	PrintInfo("• development: Enables relaxed dev mode and verbose error messages.")
	PrintInfo("• production:  Enforces strict security, valid credentials, and rejects mocks.")
	fmt.Println()

	envOptions := []string{"development (Local testing & dev)", "production (Production deployment)"}
	defaultEnvIdx := 0
	if currentEnv == "production" {
		defaultEnvIdx = 1
	}
	selectedEnvIdx := PromptSelect(reader, "Select Environment Mode", envOptions, defaultEnvIdx)
	selectedEnv := "development"
	if selectedEnvIdx == 1 {
		selectedEnv = "production"
	}
	updates["ENV"] = selectedEnv
	PrintSuccess(fmt.Sprintf("Environment mode: %s", selectedEnv))

	// 2. Server Address and Port
	currentHost := kv["HOST"]
	if currentHost == "" {
		currentHost = "0.0.0.0"
	}
	host := Prompt(reader, "Server Listen Address", currentHost)
	updates["HOST"] = host

	currentPort := kv["PORT"]
	if currentPort == "" {
		currentPort = "8080"
	}
	port := Prompt(reader, "Server Listen Port", currentPort)
	if _, err := strconv.Atoi(port); err != nil {
		PrintWarning("Invalid port number; defaulting to 8080")
		port = "8080"
	}
	updates["PORT"] = port
	PrintSuccess(fmt.Sprintf("Server binding: %s:%s", host, port))

	// 3. PostgreSQL Database Connection
	fmt.Println()
	fmt.Println("PostgreSQL Database Connection:")
	PrintInfo("VEZA stores user profiles, encrypted prekeys, and message metadata in PostgreSQL.")
	currentDB := kv["DATABASE_URL"]
	if currentDB == "" {
		currentDB = "postgres://veza@/veza?host=/tmp&sslmode=disable"
	}

	for {
		dbURL := Prompt(reader, "Database Connection URL", currentDB)
		updates["DATABASE_URL"] = dbURL

		// Live validation of database connectivity
		testConn, err := db.Connect(dbURL)
		if err != nil {
			PrintWarning(fmt.Sprintf("Could not connect to database: %v", err))
			PrintInfo("Make sure PostgreSQL is running on your machine.")
			if PromptConfirm(reader, "Use this connection URL anyway?", true) {
				break
			}
			continue
		}
		testConn.Close()
		PrintSuccess("PostgreSQL connection verified successfully!")
		break
	}

	// 4. Session / JWT Cryptographic Secret
	currentSecret := kv["SESSION_SECRET"]
	if currentSecret == "" {
		currentSecret = kv["JWT_SECRET"]
	}
	if currentSecret == "" {
		// Generate cryptographically secure 32-byte secret
		secBytes := make([]byte, 32)
		_, _ = rand.Read(secBytes)
		generatedSecret := hex.EncodeToString(secBytes)
		updates["SESSION_SECRET"] = generatedSecret
		updates["JWT_SECRET"] = generatedSecret
		PrintSuccess("Generated cryptographically secure 256-bit session secret.")
	} else {
		PrintSuccess("Session cryptographic secret already configured.")
	}

	if selectedEnv == "production" && kv["OUTBOX_ENCRYPTION_KEY"] == "" {
		outboxBytes := make([]byte, 32)
		if _, err := rand.Read(outboxBytes); err != nil {
			return fmt.Errorf("generate outbox encryption key: %w", err)
		}
		updates["OUTBOX_ENCRYPTION_KEY"] = hex.EncodeToString(outboxBytes)
		PrintSuccess("Generated cryptographically secure outbox encryption key for production.")
	}

	// 5. Email SMTP Configuration (Optional in Dev, Recommended in Prod)
	fmt.Println()
	fmt.Println("Email Service (SMTP Settings):")
	PrintInfo("Used for signup email verification codes and password recovery.")
	PrintInfo("In development mode, you can skip this if you don't need real email delivery.")
	fmt.Println()

	configureEmail := false
	if selectedEnv == "production" || kv["SMTP_USER"] != "" {
		configureEmail = true
	} else {
		configureEmail = PromptConfirm(reader, "Do you want to configure Gmail SMTP for emails?", false)
	}

	if configureEmail {
		currentSMTPHost := kv["SMTP_HOST"]
		if currentSMTPHost == "" {
			currentSMTPHost = "smtp.gmail.com"
		}
		updates["SMTP_HOST"] = Prompt(reader, "SMTP Host", currentSMTPHost)

		currentSMTPPort := kv["SMTP_PORT"]
		if currentSMTPPort == "" {
			currentSMTPPort = "587"
		}
		updates["SMTP_PORT"] = Prompt(reader, "SMTP Port", currentSMTPPort)

		updates["SMTP_USER"] = Prompt(reader, "SMTP Email Address / User", kv["SMTP_USER"])

		smtpPassHint := ""
		if kv["SMTP_PASSWORD"] != "" {
			smtpPassHint = "(press Enter to keep existing password)"
		}
		smtpPass := PromptSecret(reader, fmt.Sprintf("SMTP App Password %s", smtpPassHint))
		if smtpPass == "" && kv["SMTP_PASSWORD"] != "" {
			smtpPass = kv["SMTP_PASSWORD"]
		}
		if smtpPass != "" {
			updates["SMTP_PASSWORD"] = smtpPass
		}

		currentSMTPFrom := kv["SMTP_FROM"]
		if currentSMTPFrom == "" {
			currentSMTPFrom = updates["SMTP_USER"]
		}
		updates["SMTP_FROM"] = Prompt(reader, "Sender Email (From address)", currentSMTPFrom)
		PrintSuccess("Email SMTP configuration updated.")
	}

	// 6. Save updates atomically
	fmt.Println()
	fmt.Println("Saving updated backend configuration to backend/.env...")
	if err := UpdateEnvAtomic(envPath, updates); err != nil {
		return fmt.Errorf("failed to save backend configuration: %w", err)
	}

	PrintSuccess("Backend configuration saved successfully.")
	return nil
}
