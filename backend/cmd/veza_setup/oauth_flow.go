package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	driveScope    = "https://www.googleapis.com/auth/drive"
	tokenEndpoint = "https://oauth2.googleapis.com/token"
)

// RunOAuthWizard guides the developer through the interactive Google Drive OAuth setup.
func RunOAuthWizard(reader *bufio.Reader, envPath string, kv map[string]string) error {
	PrintSection("Google Drive Cloud Storage Setup")
	fmt.Println("VEZA needs permission to access your Google Drive so it can store application files.")
	fmt.Println("Uploaded files are stored safely in your own personal Google Drive under 'Veza-Cloud/'.")
	fmt.Println()

	// ─── Step A: Google Drive Root Folder ID ──────────────────────────────────
	PrintStep(1, 3, "Google Drive Root Folder")
	fmt.Println("Please provide the Google Drive folder where VEZA files should be stored.")
	PrintInfo("You can paste either a raw folder ID OR the full Google Drive folder URL.")
	fmt.Println()

	existingFolderID := kv["GDRIVE_ROOT_FOLDER_ID"]
	var selectedFolderID string

	for {
		input := Prompt(reader, "Google Drive Root Folder ID or URL", existingFolderID)
		if input == "" {
			return errors.New("setup cancelled or standard input closed")
		}
		folderID, err := ExtractFolderID(input)
		if err != nil {
			PrintError(fmt.Sprintf("%v", err))
			PrintInfo("Example format: 1ExampleVezaRootFolderId0000001")
			PrintInfo("Or paste link: https://drive.google.com/drive/folders/1ExampleVezaRootFolderId0000001")
			continue
		}
		selectedFolderID = folderID
		PrintSuccess(fmt.Sprintf("Validated Folder ID: %s%s%s", ColorCyan, selectedFolderID, ColorReset))
		break
	}

	// ─── Step B: OAuth Client Configuration ───────────────────────────────────
	PrintStep(2, 3, "Google Cloud OAuth Client Credentials")
	fmt.Println("To connect VEZA with your personal Google Drive, create an OAuth Client in Google Cloud:")
	fmt.Println()
	fmt.Printf("  %s1.%s Open Google Cloud Console: %s%shttps://console.cloud.google.com/apis/credentials%s\n", ColorGold, ColorReset, ColorCyan, ColorBold, ColorReset)
	fmt.Printf("  %s2.%s Select your VEZA project (e.g. 'Veza Cloud').\n", ColorGold, ColorReset)
	fmt.Printf("  %s3.%s Click %s+ CREATE CREDENTIALS%s → %sOAuth client ID%s.\n", ColorGold, ColorReset, ColorBold, ColorReset, ColorBold, ColorReset)
	fmt.Printf("  %s4.%s Application type: Select %sDesktop app%s (or Web application with redirect %shttp://localhost:8085/oauth/callback%s).\n", ColorGold, ColorReset, ColorBold, ColorReset, ColorCyan, ColorReset)
	fmt.Printf("  %s5.%s Name it %sVEZA%s and click %sCreate%s.\n", ColorGold, ColorReset, ColorBold, ColorReset, ColorBold, ColorReset)
	fmt.Printf("  %s6.%s Copy the %sClient ID%s and %sClient Secret%s.\n", ColorGold, ColorReset, ColorBold, ColorReset, ColorBold, ColorReset)
	fmt.Println()

	existingClientID := kv["GDRIVE_CLIENT_ID"]
	existingClientSecret := kv["GDRIVE_CLIENT_SECRET"]

	var clientID, clientSecret string

	for {
		clientID = Prompt(reader, "Paste your Google OAuth Client ID", existingClientID)
		clientID = strings.TrimSpace(clientID)
		if clientID == "" {
			return errors.New("setup cancelled or standard input closed")
		}
		if !strings.Contains(clientID, ".apps.googleusercontent.com") && !strings.Contains(clientID, "-") {
			PrintWarning("Client ID does not match typical Google format (.apps.googleusercontent.com). Continuing anyway.")
		}
		break
	}

	for {
		defaultHint := ""
		if existingClientSecret != "" {
			defaultHint = "(press Enter to keep existing secret)"
		}
		clientSecret = PromptSecret(reader, fmt.Sprintf("Paste your Google OAuth Client Secret %s", defaultHint))
		if clientSecret == "" && existingClientSecret != "" {
			clientSecret = existingClientSecret
		}
		if clientSecret == "" {
			return errors.New("setup cancelled or standard input closed")
		}
		break
	}
	PrintSuccess("OAuth Client credentials captured securely.")

	// ─── Step C: Google OAuth Authorization ───────────────────────────────────
	PrintStep(3, 3, "Authorize in Browser")
	fmt.Println("Now authorize VEZA to write files to your personal Google Drive.")
	fmt.Println("A browser window will open automatically. Sign in and click 'Allow'.")
	fmt.Println()

	// Find free loopback port (8085..8095)
	listener, port, err := findAvailablePort(8085, 8095)
	if err != nil {
		return fmt.Errorf("failed to bind loopback callback listener: %w", err)
	}
	defer listener.Close()

	redirectURI := fmt.Sprintf("http://localhost:%d/oauth/callback", port)

	// Cryptographically secure state parameter
	stateBytes := make([]byte, 24)
	if _, err := rand.Read(stateBytes); err != nil {
		return fmt.Errorf("generate oauth state: %w", err)
	}
	expectedState := hex.EncodeToString(stateBytes)

	authURL := fmt.Sprintf(
		"https://accounts.google.com/o/oauth2/v2/auth?client_id=%s&redirect_uri=%s&response_type=code&scope=%s&access_type=offline&prompt=consent&state=%s",
		url.QueryEscape(clientID),
		url.QueryEscape(redirectURI),
		url.QueryEscape(driveScope),
		url.QueryEscape(expectedState),
	)

	codeChan := make(chan string, 1)
	errChan := make(chan error, 1)

	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/oauth/callback" {
				http.NotFound(w, r)
				return
			}

			// Validate state
			receivedState := r.URL.Query().Get("state")
			if receivedState != expectedState {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`<html><body style="font-family:sans-serif;padding:2rem;background:#1a1111;color:#ff6b6b"><h2>Security Error: State Mismatch</h2><p>Potential CSRF detected. Please retry the authorization.</p></body></html>`))
				errChan <- errors.New("authorization state mismatch (potential CSRF or stale request)")
				return
			}

			if errMsg := r.URL.Query().Get("error"); errMsg != "" {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(fmt.Sprintf(`<html><body style="font-family:sans-serif;padding:2rem;background:#1a1111;color:#ff6b6b"><h2>Authorization Denied</h2><p>%s</p></body></html>`, errMsg)))
				errChan <- fmt.Errorf("google oauth error: %s", errMsg)
				return
			}

			code := r.URL.Query().Get("code")
			if code == "" {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`<html><body style="font-family:sans-serif;padding:2rem"><h2>Missing Authorization Code</h2></body></html>`))
				errChan <- errors.New("missing authorization code in callback")
				return
			}

			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`
				<html>
				<head><title>VEZA Authorization</title></head>
				<body style="font-family:sans-serif;padding:3rem;text-align:center;background:#0d1117;color:#c9d1d9">
					<div style="max-width:500px;margin:auto;padding:2rem;border:1px solid #30363d;border-radius:12px;background:#161b22">
						<h2 style="color:#58a6ff;margin-bottom:1rem">✓ VEZA Google Drive Connected!</h2>
						<p style="color:#8b949e;line-height:1.5">Authorization code received. You can now close this browser tab and return to your terminal.</p>
					</div>
				</body>
				</html>
			`))

			codeChan <- code
		}),
	}

	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			errChan <- err
		}
	}()

	fmt.Printf("Opening authorization URL in browser on %s%s%s ...\n\n", ColorCyan, redirectURI, ColorReset)
	openBrowser(authURL)

	fmt.Println("If the browser did not open automatically, click or paste this URL:")
	fmt.Printf("%s%s%s\n\n", ColorCyan, authURL, ColorReset)
	fmt.Printf("%sWaiting for authorization callback (timeout: 5 minutes)...%s\n", ColorGray, ColorReset)

	var authCode string
	select {
	case code := <-codeChan:
		authCode = code
	case err := <-errChan:
		_ = server.Shutdown(context.Background())
		PrintErrorDialog(fmt.Sprintf("Authorization error: %v", err), "Ensure you click 'Allow' on the Google consent screen and that desktop redirect URLs are permitted in Google Cloud Console.")
		return err
	case <-time.After(5 * time.Minute):
		_ = server.Shutdown(context.Background())
		PrintErrorDialog("Timed out waiting for authorization callback (5 minutes).", "Please restart setup and complete the Google consent screen promptly.")
		return errors.New("oauth authorization callback timed out")
	}

	_ = server.Shutdown(context.Background())

	// Exchange code for tokens
	fmt.Println()
	fmt.Println("Exchanging authorization code with Google OAuth2 service...")
	tokens, err := exchangeCodeForTokens(authCode, clientID, clientSecret, redirectURI)
	if err != nil {
		PrintErrorDialog(fmt.Sprintf("Token exchange rejected by Google: %v", err), "Check your Client ID and Client Secret in Google Cloud Console to ensure they match.")
		return err
	}

	if tokens.RefreshToken == "" {
		PrintWarning("Google did not return a new refresh_token.")
		PrintInfo("This happens if VEZA was already previously authorized without prompt=consent.")
		PrintInfo("If needed, revoke access at https://myaccount.google.com/permissions to regenerate.")
		if kv["GDRIVE_REFRESH_TOKEN"] != "" {
			tokens.RefreshToken = kv["GDRIVE_REFRESH_TOKEN"]
			PrintInfo("Retaining previously configured valid refresh token.")
		} else {
			return errors.New("no refresh token returned and none configured")
		}
	}

	// Verify Account & Quota
	fmt.Println("Verifying Google Drive account and storage quota...")
	accountInfo, err := verifyTokenAndQuota(tokens.AccessToken)
	if err == nil {
		PrintSuccess(fmt.Sprintf("Connected Google Account: %s%s (%s)%s", ColorBold, accountInfo.DisplayName, accountInfo.Email, ColorReset))
		if accountInfo.QuotaLimitBytes > 0 {
			limitGB := float64(accountInfo.QuotaLimitBytes) / (1024 * 1024 * 1024)
			usageGB := float64(accountInfo.QuotaUsageBytes) / (1024 * 1024 * 1024)
			availGB := limitGB - usageGB
			PrintSuccess(fmt.Sprintf("Personal Storage Quota: %.2f GB available (%.2f GB used of %.2f GB)", availGB, usageGB, limitGB))
		}
	} else {
		PrintWarning(fmt.Sprintf("Account check note: %v", err))
	}

	// Save atomically to .env
	fmt.Println("Saving configuration securely into backend/.env (permissions 0600)...")
	err = UpdateEnvAtomic(envPath, map[string]string{
		"GDRIVE_ROOT_FOLDER_ID": selectedFolderID,
		"GDRIVE_CLIENT_ID":      clientID,
		"GDRIVE_CLIENT_SECRET":  clientSecret,
		"GDRIVE_REFRESH_TOKEN":  tokens.RefreshToken,
	})
	if err != nil {
		return fmt.Errorf("failed to save configuration: %w", err)
	}

	fmt.Println()
	PrintBox("Google Drive Configuration", []string{
		"Root Folder:  Configured (" + selectedFolderID + ")",
		"OAuth Client: Configured (" + clientID[:min(12, len(clientID))] + "...)",
		"Tokens:       Securely Stored in backend/.env",
		"Permissions:  Restricted (0600)",
		"Secrets:      Hidden",
	})

	return nil
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
}

func exchangeCodeForTokens(code, clientID, clientSecret, redirectURI string) (*tokenResponse, error) {
	data := url.Values{
		"code":          {code},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"redirect_uri":  {redirectURI},
		"grant_type":    {"authorization_code"},
	}

	resp, err := http.PostForm(tokenEndpoint, data)
	if err != nil {
		return nil, fmt.Errorf("post token request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read token response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d: %s", resp.StatusCode, sanitizeGoogleError(body))
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, fmt.Errorf("parse token response: %w", err)
	}
	return &tr, nil
}

type accountQuotaInfo struct {
	DisplayName     string
	Email           string
	QuotaLimitBytes int64
	QuotaUsageBytes int64
}

func verifyTokenAndQuota(accessToken string) (*accountQuotaInfo, error) {
	req, err := http.NewRequest("GET", "https://www.googleapis.com/drive/v3/about?fields=user,storageQuota", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(b))
	}

	var aboutResp struct {
		User struct {
			DisplayName  string `json:"displayName"`
			EmailAddress string `json:"emailAddress"`
		} `json:"user"`
		StorageQuota struct {
			Limit string `json:"limit"`
			Usage string `json:"usage"`
		} `json:"storageQuota"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&aboutResp); err != nil {
		return nil, err
	}

	limitBytes, _ := strconv.ParseInt(aboutResp.StorageQuota.Limit, 10, 64)
	usageBytes, _ := strconv.ParseInt(aboutResp.StorageQuota.Usage, 10, 64)

	return &accountQuotaInfo{
		DisplayName:     aboutResp.User.DisplayName,
		Email:           aboutResp.User.EmailAddress,
		QuotaLimitBytes: limitBytes,
		QuotaUsageBytes: usageBytes,
	}, nil
}

func sanitizeGoogleError(body []byte) string {
	var errResp struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &errResp); err == nil && errResp.Error != "" {
		if errResp.ErrorDescription != "" {
			return fmt.Sprintf("%s (%s)", errResp.Error, errResp.ErrorDescription)
		}
		return errResp.Error
	}
	return string(body)
}

func findAvailablePort(start, end int) (net.Listener, int, error) {
	for port := start; port <= end; port++ {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return l, port, nil
		}
	}
	return nil, 0, fmt.Errorf("no available loopback ports between %d and %d", start, end)
}

func openBrowser(targetURL string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.Command("xdg-open", targetURL)
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		return
	}
	_ = cmd.Start()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// PrintBox formats a stylized status box.
func PrintBox(title string, lines []string) {
	width := 60
	fmt.Printf("%s%s┌─ %s %s┐%s\n", ColorBold, ColorGold, title, strings.Repeat("─", max(0, width-len(title)-5)), ColorReset)
	for _, l := range lines {
		padding := max(0, width-len(l)-4)
		fmt.Printf("%s%s│%s  %s%s%s%s│%s\n", ColorBold, ColorGold, ColorReset, l, ColorReset, strings.Repeat(" ", padding), ColorBold+ColorGold, ColorReset)
	}
	fmt.Printf("%s%s└%s┘%s\n", ColorBold, ColorGold, strings.Repeat("─", width-2), ColorReset)
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
