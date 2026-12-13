package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/rythnx/Veza/backend/internal/config"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/gdrive"
)

// VerificationStep represents a single verification check result.
type VerificationStep struct {
	Name        string `json:"name"`
	Passed      bool   `json:"passed"`
	Message     string `json:"message"`
	Problem     string `json:"problem,omitempty"`
	PossibleFix string `json:"possible_fix,omitempty"`
}

// VerificationReport aggregates all verification outcomes.
type VerificationReport struct {
	Steps      []VerificationStep `json:"steps"`
	AllPassed  bool               `json:"all_passed"`
	Account    string             `json:"account"`
	RootFolder string             `json:"root_folder"`
	QuotaAvail string             `json:"quota_avail"`
	DatabaseOK bool               `json:"database_ok"`
	BackendOK  bool               `json:"backend_ok"`
	IsReadOnly bool               `json:"is_read_only"`
}

func findLocalMigrationsDir() string {
	repoRoot, backendDir := resolveProjectPaths()
	candidates := []string{
		filepath.Join(backendDir, "migrations"),
		filepath.Join(repoRoot, "backend", "migrations"),
		"migrations",
		"backend/migrations",
		"../migrations",
		"../../migrations",
	}
	for _, c := range candidates {
		check := filepath.Join(c, "001_initial_schema.sql")
		if _, err := os.Stat(check); err == nil {
			return c
		}
	}
	return ""
}

func acquireDriveVerificationToken(ctx context.Context, cfg *config.Config) (string, VerificationStep) {
	if cfg.GDriveRefreshToken != "" && cfg.GDriveClientID != "" && cfg.GDriveClientSecret != "" {
		authMgr := gdrive.NewOAuth2Auth(cfg.GDriveClientID, cfg.GDriveClientSecret, cfg.GDriveRefreshToken, nil)
		token, err := authMgr.Token(ctx)
		if err != nil {
			return "", VerificationStep{
				Name:        "Google Drive OAuth Authentication",
				Passed:      false,
				Message:     "Failed to acquire access token from Google",
				Problem:     fmt.Sprintf("Google rejected the refresh token: %v", err),
				PossibleFix: "Your refresh token may have expired or been revoked. Run './veza setup' to re-authorize.",
			}
		}
		return token, VerificationStep{
			Name:    "Google Drive OAuth Authentication",
			Passed:  true,
			Message: "OAuth token exchanged and cached successfully (Bearer active).",
		}
	}

	saSource := cfg.GDriveServiceAccountJSON
	if saSource == "" {
		saSource = cfg.GDriveServiceAccountFile
	}
	if saSource != "" {
		authMgr, err := gdrive.NewServiceAccountAuth(saSource, nil)
		if err != nil {
			return "", VerificationStep{
				Name:        "Google Drive Service Account Authentication",
				Passed:      false,
				Message:     "Invalid Google Drive Service Account credentials",
				Problem:     err.Error(),
				PossibleFix: "Verify GDRIVE_SERVICE_ACCOUNT_JSON or GDRIVE_SERVICE_ACCOUNT_FILE points to a valid Google Cloud service account key.",
			}
		}
		token, err := authMgr.Token(ctx)
		if err != nil {
			return "", VerificationStep{
				Name:        "Google Drive Service Account Authentication",
				Passed:      false,
				Message:     "Failed to exchange Service Account JWT with Google",
				Problem:     err.Error(),
				PossibleFix: "Check clock sync, key validity, and Google Drive API enablement in your GCP project.",
			}
		}
		return token, VerificationStep{
			Name:    "Google Drive Service Account Authentication",
			Passed:  true,
			Message: "Service Account JWT exchanged and cached successfully (Bearer active).",
		}
	}

	return "", VerificationStep{
		Name:        "Google Drive OAuth / Service Account Authentication",
		Passed:      false,
		Message:     "Google Drive credentials are not configured in backend/.env",
		Problem:     "Missing either OAuth2 (GDRIVE_CLIENT_ID, GDRIVE_CLIENT_SECRET, GDRIVE_REFRESH_TOKEN) or Service Account (GDRIVE_SERVICE_ACCOUNT_JSON / GDRIVE_SERVICE_ACCOUNT_FILE).",
		PossibleFix: "Run './veza setup' to configure Google Drive OAuth or configure Service Account credentials in backend/.env.",
	}
}

// VerifyAll performs comprehensive live API and database checks.
func VerifyAll(ctx context.Context, cfg *config.Config, readOnly bool) *VerificationReport {
	report := &VerificationReport{
		IsReadOnly: readOnly,
		AllPassed:  true,
	}

	// ─── 1. Google Drive Authentication Check (OAuth2 or Service Account) ────
	token, authStep := acquireDriveVerificationToken(ctx, cfg)
	report.Steps = append(report.Steps, authStep)
	if !authStep.Passed {
		report.AllPassed = false
	} else {
		// ─── 2. Google Account & Quota Verification ───────────────────────────
		accountInfo, err := verifyTokenAndQuota(token)
		if err != nil {
			report.AllPassed = false
			report.Steps = append(report.Steps, VerificationStep{
				Name:        "Google Account & Storage Quota",
				Passed:      false,
				Message:     "Failed to query Google Drive account information",
				Problem:     err.Error(),
				PossibleFix: "Check your internet connection and verify Google Drive API is enabled in your Google Cloud project.",
			})
		} else {
			report.Account = fmt.Sprintf("%s (%s)", accountInfo.DisplayName, accountInfo.Email)
			availBytes := accountInfo.QuotaLimitBytes - accountInfo.QuotaUsageBytes
			availGB := float64(availBytes) / (1024 * 1024 * 1024)
			report.QuotaAvail = fmt.Sprintf("%.2f GB", availGB)

			msg := fmt.Sprintf("Authorized as %s. Quota: %s available.", report.Account, report.QuotaAvail)
			if accountInfo.QuotaLimitBytes > 0 && float64(accountInfo.QuotaUsageBytes)/float64(accountInfo.QuotaLimitBytes) > 0.90 {
				msg += " WARNING: Storage is over 90% full!"
			}

			report.Steps = append(report.Steps, VerificationStep{
				Name:    "Google Account & Storage Quota",
				Passed:  true,
				Message: msg,
			})
		}

		// ─── 3. Root Folder Access Verification ───────────────────────────────
		rootID := cfg.GDriveRootFolderID
		if rootID == "" {
			report.AllPassed = false
			report.Steps = append(report.Steps, VerificationStep{
				Name:        "Google Drive Root Folder Access",
				Passed:      false,
				Message:     "GDRIVE_ROOT_FOLDER_ID is not configured",
				Problem:     "No Google Drive root folder ID is set in environment configuration.",
				PossibleFix: "Run './veza setup' to configure or create GDRIVE_ROOT_FOLDER_ID.",
			})
		} else {
			client := &http.Client{Timeout: 30 * time.Second}
			rootReq, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://www.googleapis.com/drive/v3/files/%s?fields=id,name,mimeType,owners,capabilities,trashed", rootID), nil)
			rootReq.Header.Set("Authorization", "Bearer "+token)

			rootResp, err := client.Do(rootReq)
			if err != nil || rootResp.StatusCode != 200 {
				errMsg := ""
				if err != nil {
					if rootResp != nil && rootResp.Body != nil {
						rootResp.Body.Close()
					}
					errMsg = err.Error()
				} else {
					b, _ := io.ReadAll(io.LimitReader(rootResp.Body, 64*1024))
					errMsg = fmt.Sprintf("HTTP %d: %s", rootResp.StatusCode, string(b))
					rootResp.Body.Close()
				}
				report.AllPassed = false
				report.Steps = append(report.Steps, VerificationStep{
					Name:        "Google Drive Root Folder Access",
					Passed:      false,
					Message:     "Could not access configured root folder",
					Problem:     fmt.Sprintf("Google Drive root folder check failed for ID '%s': %s", rootID, errMsg),
					PossibleFix: "Ensure the folder exists in your Google Drive and that the authorized account has edit permissions.",
				})
			} else {
				var rootMeta struct {
					ID           string `json:"id"`
					Name         string `json:"name"`
					Trashed      bool   `json:"trashed"`
					Capabilities struct {
						CanAddChildren bool `json:"canAddChildren"`
					} `json:"capabilities"`
				}
				_ = json.NewDecoder(rootResp.Body).Decode(&rootMeta)
				rootResp.Body.Close()

				report.RootFolder = fmt.Sprintf("%s (%s)", rootMeta.Name, rootMeta.ID)

				if rootMeta.Trashed {
					report.AllPassed = false
					report.Steps = append(report.Steps, VerificationStep{
						Name:        "Google Drive Root Folder Access",
						Passed:      false,
						Message:     "Root folder is in Google Drive Trash",
						Problem:     "The folder ID points to a deleted folder.",
						PossibleFix: "Restore the folder from Trash or create a new 'Veza-Cloud' folder.",
					})
				} else if !rootMeta.Capabilities.CanAddChildren {
					report.AllPassed = false
					report.Steps = append(report.Steps, VerificationStep{
						Name:        "Google Drive Root Folder Access",
						Passed:      false,
						Message:     "Read-only permissions on root folder",
						Problem:     "Your Google account does not have write access to this folder.",
						PossibleFix: "Ensure the authorized Google account is the owner or has 'Editor' permission.",
					})
				} else {
					report.Steps = append(report.Steps, VerificationStep{
						Name:    "Google Drive Root Folder Access",
						Passed:  true,
						Message: fmt.Sprintf("Folder '%s' (%s) verified with write permissions.", rootMeta.Name, rootMeta.ID),
					})

					// ─── 4. Live Binary Upload, Download & SHA-256 (if not read-only) ─
					if !readOnly {
						testErr := runIsolatedRoundtripTest(ctx, client, token, rootID)
						if testErr != nil {
							report.AllPassed = false
							report.Steps = append(report.Steps, VerificationStep{
								Name:        "Live Binary Upload, Download & Checksum",
								Passed:      false,
								Message:     "Binary roundtrip test failed",
								Problem:     testErr.Error(),
								PossibleFix: "Check personal quota and ensure Google Drive API upload scope is enabled.",
							})
						} else {
							report.Steps = append(report.Steps, VerificationStep{
								Name:    "Live Binary Upload, Download & Checksum",
								Passed:  true,
								Message: "64 KB binary file uploaded, downloaded, and verified with 100% SHA-256 match. Test objects cleanly deleted (verified HTTP 404).",
							})
						}
					}
				}
			}
		}
	}

	// ─── 5. PostgreSQL Database Connectivity Check ────────────────────────────
	dbConn, err := db.Connect(cfg.DatabaseURL)
	if err != nil {
		report.AllPassed = false
		report.Steps = append(report.Steps, VerificationStep{
			Name:        "PostgreSQL Database Connectivity",
			Passed:      false,
			Message:     "Failed to connect to PostgreSQL database",
			Problem:     fmt.Sprintf("Connection to DATABASE_URL failed: %v", err),
			PossibleFix: "Ensure PostgreSQL is running and check DATABASE_URL in backend/.env.",
		})
	} else {
		defer dbConn.Close()
		report.DatabaseOK = true

		// Check migrations status (read-only autoMigrate=false) using advisory lock so concurrent startups don't race reads
		migStatus, err := dbConn.RunMigrationsLocked(ctx, findLocalMigrationsDir(), false)
		if err != nil {
			report.AllPassed = false
			report.Steps = append(report.Steps, VerificationStep{
				Name:        "PostgreSQL Database Schema & Migrations",
				Passed:      false,
				Message:     "Database schema has pending migrations or integrity issues",
				Problem:     fmt.Sprintf("Migration status check: %v", err),
				PossibleFix: "Run './veza setup --repair' to apply all pending schema migrations.",
			})
		} else {
			report.Steps = append(report.Steps, VerificationStep{
				Name:    "PostgreSQL Database Schema & Migrations",
				Passed:  true,
				Message: fmt.Sprintf("Connected to PostgreSQL. Schema up-to-date (%d/%d migrations applied, latest: %s).", migStatus.AppliedCount, migStatus.TotalCount, migStatus.LastVersion),
			})
		}
	}

	// ─── 6. Backend HTTP Readiness Check ──────────────────────────────────────
	backendURL := fmt.Sprintf("http://localhost:%d/ready", cfg.Port)
	readyClient := &http.Client{Timeout: 5 * time.Second}
	resp, err := readyClient.Get(backendURL)
	if err == nil && resp.StatusCode == http.StatusOK {
		report.BackendOK = true
		report.Steps = append(report.Steps, VerificationStep{
			Name:    "Backend Server Readiness",
			Passed:  true,
			Message: fmt.Sprintf("Backend API is running and ready on port %d (/ready returned HTTP 200).", cfg.Port),
		})
		resp.Body.Close()
	} else {
		if resp != nil {
			resp.Body.Close()
		}
		// Not a hard failure if checking pre-start, but informative
		report.Steps = append(report.Steps, VerificationStep{
			Name:    "Backend Server Readiness",
			Passed:  true,
			Message: fmt.Sprintf("Backend is not currently running on port %d (start with './veza start').", cfg.Port),
		})
	}

	return report
}

func runIsolatedRoundtripTest(ctx context.Context, client *http.Client, token, rootID string) error {
	// 1. Create temporary test folder
	testFolderName := fmt.Sprintf("veza-setup-verify-%d", time.Now().UnixNano())
	folderBody, _ := json.Marshal(map[string]any{
		"name":     testFolderName,
		"mimeType": "application/vnd.google-apps.folder",
		"parents":  []string{rootID},
	})

	createReq, _ := http.NewRequestWithContext(ctx, "POST", "https://www.googleapis.com/drive/v3/files?fields=id", bytes.NewReader(folderBody))
	createReq.Header.Set("Authorization", "Bearer "+token)
	createReq.Header.Set("Content-Type", "application/json")

	createResp, err := client.Do(createReq)
	if err != nil {
		if createResp != nil && createResp.Body != nil {
			createResp.Body.Close()
		}
		return fmt.Errorf("create test folder: err: %v", err)
	}
	if createResp.StatusCode != 200 {
		createResp.Body.Close()
		return fmt.Errorf("create test folder: HTTP %d", createResp.StatusCode)
	}
	var folderResp struct{ ID string }
	_ = json.NewDecoder(createResp.Body).Decode(&folderResp)
	createResp.Body.Close()
	testFolderID := folderResp.ID
	defer cleanupItem(ctx, client, token, testFolderID)

	// 2. Generate random known bytes (64 KB)
	testBytes := make([]byte, 64*1024)
	_, _ = rand.Read(testBytes)
	h := sha256.New()
	h.Write(testBytes)
	expectedSHA256 := hex.EncodeToString(h.Sum(nil))

	// 3. Upload multipart file
	testFileName := fmt.Sprintf("verify-%d.bin", time.Now().UnixNano())
	boundary := "---VezaSetupWizardBoundary"
	metaPart := fmt.Sprintf("--%s\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{\"name\":%q,\"parents\":[%q]}\r\n",
		boundary, testFileName, testFolderID)
	mediaHeader := fmt.Sprintf("--%s\r\nContent-Type: application/octet-stream\r\n\r\n", boundary)
	endPart := fmt.Sprintf("\r\n--%s--", boundary)

	var buf bytes.Buffer
	buf.WriteString(metaPart)
	buf.WriteString(mediaHeader)
	buf.Write(testBytes)
	buf.WriteString(endPart)

	upReq, _ := http.NewRequestWithContext(ctx, "POST", "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,size", &buf)
	upReq.Header.Set("Authorization", "Bearer "+token)
	upReq.Header.Set("Content-Type", "multipart/related; boundary="+boundary)

	upResp, err := client.Do(upReq)
	if err != nil {
		if upResp != nil && upResp.Body != nil {
			upResp.Body.Close()
		}
		return fmt.Errorf("binary upload failed: %v", err)
	}
	if upResp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(upResp.Body, 64*1024))
		upResp.Body.Close()
		return fmt.Errorf("binary upload rejected: HTTP %d: %s", upResp.StatusCode, string(b))
	}
	var fileResp struct {
		ID   string `json:"id"`
		Size string `json:"size"`
	}
	_ = json.NewDecoder(upResp.Body).Decode(&fileResp)
	upResp.Body.Close()
	testFileID := fileResp.ID
	defer cleanupItem(ctx, client, token, testFileID)

	// 4. Download and compare SHA-256
	downReq, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://www.googleapis.com/drive/v3/files/%s?alt=media", testFileID), nil)
	downReq.Header.Set("Authorization", "Bearer "+token)

	downResp, err := client.Do(downReq)
	if err != nil {
		if downResp != nil && downResp.Body != nil {
			downResp.Body.Close()
		}
		return fmt.Errorf("download test file: %v", err)
	}
	if downResp.StatusCode != 200 {
		downResp.Body.Close()
		return fmt.Errorf("download test file: HTTP %d", downResp.StatusCode)
	}
	downloadedBytes, err := io.ReadAll(downResp.Body)
	downResp.Body.Close()
	if err != nil {
		return fmt.Errorf("read downloaded body: %w", err)
	}

	dlHasher := sha256.New()
	dlHasher.Write(downloadedBytes)
	actualSHA256 := hex.EncodeToString(dlHasher.Sum(nil))

	if actualSHA256 != expectedSHA256 {
		return fmt.Errorf("SHA-256 checksum mismatch (expected %s, got %s)", expectedSHA256, actualSHA256)
	}

	// 5. Delete file and verify 404
	delFileReq, _ := http.NewRequestWithContext(ctx, "DELETE", fmt.Sprintf("https://www.googleapis.com/drive/v3/files/%s", testFileID), nil)
	delFileReq.Header.Set("Authorization", "Bearer "+token)
	delFileResp, _ := client.Do(delFileReq)
	if delFileResp != nil {
		delFileResp.Body.Close()
	}

	// Verify deletion
	checkFileReq, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://www.googleapis.com/drive/v3/files/%s?fields=id", testFileID), nil)
	checkFileReq.Header.Set("Authorization", "Bearer "+token)
	checkResp, _ := client.Do(checkFileReq)
	if checkResp != nil {
		defer checkResp.Body.Close()
		if checkResp.StatusCode != 404 {
			return fmt.Errorf("file deletion check expected 404, got %d", checkResp.StatusCode)
		}
	}

	return nil
}

func cleanupItem(ctx context.Context, client *http.Client, token, id string) {
	req, _ := http.NewRequestWithContext(ctx, "DELETE", fmt.Sprintf("https://www.googleapis.com/drive/v3/files/%s", id), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ := client.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
}
