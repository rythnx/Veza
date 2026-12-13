package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/rythnx/Veza/backend/internal/config"
	"github.com/rythnx/Veza/backend/internal/db"
)

func main() {
	checkFlag := flag.Bool("check", false, "Read-only verification of existing configuration and connectivity")
	repairFlag := flag.Bool("repair", false, "Diagnose configuration issues and apply proposed fixes interactively")
	helpFlag := flag.Bool("help", false, "Show help and usage information")
	flag.BoolVar(helpFlag, "h", false, "Show help (shorthand)")

	flag.Parse()

	if *helpFlag {
		printUsage()
		return
	}

	reader := bufio.NewReader(os.Stdin)

	// Resolve repository root and backend directory
	repoRoot, backendDir := resolveProjectPaths()
	envPath := filepath.Join(backendDir, ".env")

	if *checkFlag {
		runCheckMode(envPath, repoRoot)
		return
	}

	if *repairFlag {
		runRepairMode(reader, envPath, repoRoot)
		return
	}

	// Interactive Wizard Mode
	runInteractiveWizard(reader, envPath, repoRoot)
}

func printUsage() {
	PrintBanner()
	fmt.Println("Usage: ./veza setup [options]")
	fmt.Println()
	fmt.Println("Options:")
	fmt.Println("  (no flags)     Launch the interactive VEZA setup wizard.")
	fmt.Println("  --check        Read-only audit: verify Google Drive, database, and configuration.")
	fmt.Println("  --repair       Diagnose issues and interactively apply fixes (e.g. migrations).")
	fmt.Println("  --help, -h     Show this help message.")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  ./veza setup           # First-time setup or re-configuration")
	fmt.Println("  ./veza setup --check   # Check health without modifying any files")
	fmt.Println("  ./veza setup --repair  # Fix pending migrations or broken settings")
	fmt.Println()
}

func resolveProjectPaths() (repoRoot, backendDir string) {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}

	// Case 1: Running from repo root
	if _, err := os.Stat(filepath.Join(cwd, "backend", "internal")); err == nil {
		return cwd, filepath.Join(cwd, "backend")
	}

	// Case 2: Running from backend directory
	if filepath.Base(cwd) == "backend" {
		parent := filepath.Dir(cwd)
		return parent, cwd
	}

	// Case 3: Parent directory search
	p := cwd
	for i := 0; i < 4; i++ {
		if _, err := os.Stat(filepath.Join(p, "backend", "internal")); err == nil {
			return p, filepath.Join(p, "backend")
		}
		p = filepath.Dir(p)
	}

	return cwd, filepath.Join(cwd, "backend")
}

func runCheckMode(envPath, repoRoot string) {
	fmt.Println()
	fmt.Printf("%s%s✦ VEZA — Read-Only Configuration Check%s\n", ColorBold, ColorGold, ColorReset)
	fmt.Println("Inspecting configuration, Google Drive status, and database connectivity...")
	fmt.Println()

	status, err := InspectConfig(envPath, repoRoot)
	if err != nil {
		PrintError(fmt.Sprintf("Failed to read configuration: %v", err))
		os.Exit(1)
	}

	fmt.Printf("• Configuration file: %s%s%s (exists: %v)\n", ColorCyan, envPath, ColorReset, status.EnvExists)
	fmt.Printf("• Gitignore coverage: %v\n", status.GitignoreCovered)
	fmt.Printf("• Environment mode:   %s%s%s\n", ColorBold, status.AppEnv, ColorReset)
	fmt.Printf("• Server Address:     %s:%s\n", status.Host, status.Port)
	fmt.Printf("• Database URL:       %s\n", status.DatabaseURLMasked)
	fmt.Printf("• Google Drive Root:  %s\n", status.RootFolderID)
	fmt.Printf("• OAuth Client ID:    %v\n", status.ClientIDConfigured)
	fmt.Printf("• OAuth Secret:       %s\n", status.ClientSecretMasked)
	fmt.Printf("• OAuth Refresh Token:%s\n", status.RefreshTokenMasked)
	fmt.Println()

	cfg, err := config.Load()
	if err != nil {
		PrintError(fmt.Sprintf("Configuration incomplete or invalid: %v", err))
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	report := VerifyAll(ctx, cfg, true) // readOnly = true
	fmt.Println("Verification Results:")
	for _, step := range report.Steps {
		if step.Passed {
			PrintSuccess(fmt.Sprintf("%s: %s", step.Name, step.Message))
		} else {
			PrintError(fmt.Sprintf("%s: %s", step.Name, step.Message))
			if step.Problem != "" {
				PrintInfo(fmt.Sprintf("Problem: %s", step.Problem))
			}
			if step.PossibleFix != "" {
				PrintInfo(fmt.Sprintf("Fix: %s", step.PossibleFix))
			}
		}
	}
	fmt.Println()

	if report.AllPassed {
		PrintSuccess("All checks PASSED. VEZA is fully configured and operational.")
		os.Exit(0)
	} else {
		PrintError("One or more configuration checks FAILED. Run './veza setup' or './veza setup --repair'.")
		os.Exit(1)
	}
}

func runRepairMode(reader *bufio.Reader, envPath, repoRoot string) {
	fmt.Println()
	fmt.Printf("%s%s✦ VEZA — Configuration Repair & Diagnostic Utility%s\n", ColorBold, ColorGold, ColorReset)
	fmt.Println("Diagnosing environment issues and proposing automated fixes...")
	fmt.Println()

	kv, _, _ := ReadEnv(envPath)
	repairsNeeded := 0

	// 1. Check Gitignore
	covered, _ := CheckGitignore(repoRoot)
	if !covered {
		repairsNeeded++
		PrintWarning(".env is not explicitly ignored in .gitignore!")
		if PromptConfirm(reader, "Add .env and .env.backup* to .gitignore?", true) {
			giPath := filepath.Join(repoRoot, ".gitignore")
			f, err := os.OpenFile(giPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
			if err == nil {
				_, _ = f.WriteString("\n# VEZA Environment Secrets\n.env\n.env.*\n*.env\n")
				f.Close()
				PrintSuccess("Updated .gitignore with .env rules.")
			}
		}
	} else {
		PrintSuccess(".gitignore safely covers .env files.")
	}

	// 2. Check Database Connectivity & Migrations
	dbURL := kv["DATABASE_URL"]
	if dbURL == "" {
		dbURL = "postgres://veza@/veza?host=/tmp&sslmode=disable"
	}

	dbConn, err := db.Connect(dbURL)
	if err != nil {
		repairsNeeded++
		PrintError(fmt.Sprintf("Cannot connect to PostgreSQL at %s: %v", maskURL(dbURL), err))
		PrintInfo("Ensure PostgreSQL is running on your machine.")
	} else {
		defer dbConn.Close()
		PrintSuccess("PostgreSQL connection verified.")

		checkCtx, checkCancel := context.WithTimeout(context.Background(), 15*time.Second)
		migStatus, err := dbConn.RunMigrationsLocked(checkCtx, findLocalMigrationsDir(), false)
		checkCancel()
		if err != nil {
			repairsNeeded++
			PrintWarning(fmt.Sprintf("Database has pending migrations: %v", err))
			if PromptConfirm(reader, "Apply all pending database migrations now?", true) {
				applyCtx, applyCancel := context.WithTimeout(context.Background(), 60*time.Second)
				appliedStatus, appErr := dbConn.RunMigrationsLocked(applyCtx, findLocalMigrationsDir(), true)
				applyCancel()
				if appErr != nil {
					PrintError(fmt.Sprintf("Migration failed: %v", appErr))
				} else {
					PrintSuccess(fmt.Sprintf("Applied all migrations successfully (%d/%d, latest: %s).",
						appliedStatus.AppliedCount, appliedStatus.TotalCount, appliedStatus.LastVersion))
				}
			}
		} else {
			PrintSuccess(fmt.Sprintf("Database schema is fully up-to-date (%d/%d applied).", migStatus.AppliedCount, migStatus.TotalCount))
		}
	}

	// 3. Check Google Drive credentials (OAuth2 or Service Account)
	hasServiceAccount := kv["GDRIVE_SERVICE_ACCOUNT_JSON"] != "" || kv["GDRIVE_SERVICE_ACCOUNT_FILE"] != ""
	hasOAuth := kv["GDRIVE_REFRESH_TOKEN"] != "" && kv["GDRIVE_CLIENT_ID"] != "" && kv["GDRIVE_CLIENT_SECRET"] != ""
	if !hasServiceAccount && !hasOAuth {
		repairsNeeded++
		PrintWarning("Google Drive credentials (OAuth 2.0 or Service Account) are missing.")
		if PromptConfirm(reader, "Launch Google Drive OAuth setup now?", true) {
			_ = RunOAuthWizard(reader, envPath, kv)
		}
	} else if hasServiceAccount {
		PrintSuccess("Google Drive Service Account credentials are configured.")
	} else {
		PrintSuccess("Google Drive OAuth credentials are configured.")
	}

	fmt.Println()
	if repairsNeeded == 0 {
		PrintSuccess("No configuration repairs needed! Your setup is healthy.")
	} else {
		PrintSuccess("Diagnostic and repair process completed.")
	}
}

func runInteractiveWizard(reader *bufio.Reader, envPath, repoRoot string) {
	PrintBanner()

	kv, _, _ := ReadEnv(envPath)
	hasGDrive := kv["GDRIVE_REFRESH_TOKEN"] != "" || kv["GDRIVE_SERVICE_ACCOUNT_JSON"] != "" || kv["GDRIVE_SERVICE_ACCOUNT_FILE"] != ""
	isConfigured := hasGDrive && kv["DATABASE_URL"] != ""

	if isConfigured {
		fmt.Printf("%sYour installation is already configured.%s\n\n", ColorBold, ColorReset)
		fmt.Printf("  Google Drive:          %sConnected%s\n", ColorGreen, ColorReset)
		fmt.Printf("  Database:              %sConnected%s\n", ColorGreen, ColorReset)
		fmt.Printf("  Backend Configuration: %sValid%s\n\n", ColorGreen, ColorReset)

		options := []string{
			"Verify Everything (Recommended)",
			"Reconfigure Google Drive Storage",
			"Update Application & Backend Settings",
			"Repair Configuration & Run Migrations",
			"Exit",
		}

		choice := PromptSelect(reader, "What would you like to do?", options, 0)
		switch choice {
		case 0:
			runVerificationStep(reader, envPath)
		case 1:
			_ = RunOAuthWizard(reader, envPath, kv)
			runVerificationStep(reader, envPath)
		case 2:
			_ = RunBackendConfigWizard(reader, envPath, kv)
		case 3:
			runRepairMode(reader, envPath, repoRoot)
		case 4:
			fmt.Println("Exiting VEZA setup. Goodbye!")
			return
		}
		return
	}

	// Unconfigured / Initial Setup Menu
	options := []string{
		"Complete Setup (Recommended — guides through everything)",
		"Google Drive Storage Only",
		"Backend Configuration Only",
		"Verify Existing Configuration",
		"Exit",
	}

	choice := PromptSelect(reader, "What would you like to configure?", options, 0)
	switch choice {
	case 0: // Complete Setup
		PrintSection("Starting Complete VEZA Setup")

		// Step 1: Backend configuration
		if err := RunBackendConfigWizard(reader, envPath, kv); err != nil {
			PrintError(fmt.Sprintf("Backend configuration step failed: %v", err))
		}

		// Re-read kv after backend config
		kv, _, _ = ReadEnv(envPath)

		// Step 2: Google Drive OAuth
		if err := RunOAuthWizard(reader, envPath, kv); err != nil {
			PrintError(fmt.Sprintf("Google Drive setup step failed: %v", err))
		}

		// Step 3: Run Database Migrations
		runMigrationsStep(envPath)

		// Step 4: Full Live Verification
		runVerificationStep(reader, envPath)

		// Final guidance
		fmt.Println()
		PrintSection("Setup Finished!")
		fmt.Printf("%s🎉 VEZA is configured and ready to run!%s\n\n", ColorBold+ColorGreen, ColorReset)
		fmt.Printf("To launch VEZA, execute:\n")
		fmt.Printf("  %s%s./veza start%s\n\n", ColorBold, ColorGold, ColorReset)
		fmt.Printf("To verify health at any time:\n")
		fmt.Printf("  %s./veza setup --check%s\n\n", ColorCyan, ColorReset)

	case 1: // Google Drive Only
		if err := RunOAuthWizard(reader, envPath, kv); err == nil {
			runVerificationStep(reader, envPath)
		}
	case 2: // Backend Configuration Only
		_ = RunBackendConfigWizard(reader, envPath, kv)
	case 3: // Verify Existing
		runVerificationStep(reader, envPath)
	case 4: // Exit
		fmt.Println("Exiting VEZA setup. Goodbye!")
		return
	}
}

func runMigrationsStep(envPath string) {
	kv, _, _ := ReadEnv(envPath)
	dbURL := kv["DATABASE_URL"]
	if dbURL == "" {
		dbURL = "postgres://veza@/veza?host=/tmp&sslmode=disable"
	}

	dbConn, err := db.Connect(dbURL)
	if err != nil {
		PrintWarning(fmt.Sprintf("Skipping automatic migrations: could not connect to database (%v)", err))
		return
	}
	defer dbConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	status, err := dbConn.RunMigrationsLocked(ctx, findLocalMigrationsDir(), true)
	if err != nil {
		PrintWarning(fmt.Sprintf("Migration runner: %v", err))
	} else {
		PrintSuccess(fmt.Sprintf("Database migrations up-to-date (applied %d/%d, latest: %s).", status.AppliedCount, status.TotalCount, status.LastVersion))
	}
}

func runVerificationStep(reader *bufio.Reader, envPath string) {
	PrintSection("Automated Live Verification")
	fmt.Println("Performing live Google Drive API checks, binary upload/download roundtrip, and database inspection...")
	fmt.Println()

	cfg, err := config.Load()
	if err != nil {
		PrintError(fmt.Sprintf("Cannot load configuration: %v", err))
		return
	}

	for {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		report := VerifyAll(ctx, cfg, false) // full live check with upload/download
		cancel()

		for _, step := range report.Steps {
			if step.Passed {
				PrintSuccess(fmt.Sprintf("%s: %s", step.Name, step.Message))
			} else {
				PrintError(fmt.Sprintf("%s: %s", step.Name, step.Message))
			}
		}

		if report.AllPassed {
			fmt.Println()
			PrintSuccess("All Google Drive and backend verifications PASSED completely!")
			break
		}

		// If failed, find the first failed step and show error dialog
		var failedStep VerificationStep
		for _, s := range report.Steps {
			if !s.Passed {
				failedStep = s
				break
			}
		}

		PrintErrorDialog(failedStep.Problem, failedStep.PossibleFix)

		failOptions := []string{
			"Retry Verification",
			"Reconfigure Google Drive",
			"Skip For Now",
			"Exit",
		}
		failChoice := PromptSelect(reader, "What would you like to do?", failOptions, 0)
		if failChoice == 0 {
			continue // retry loop
		} else if failChoice == 1 {
			kv, _, _ := ReadEnv(envPath)
			_ = RunOAuthWizard(reader, envPath, kv)
			continue
		} else if failChoice == 2 {
			PrintWarning("Skipping verification step. Note: Google Drive is not fully verified.")
			break
		} else {
			fmt.Println("Exiting setup.")
			return
		}
	}
}
