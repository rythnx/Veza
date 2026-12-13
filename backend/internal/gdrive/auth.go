package gdrive

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultTokenURI = "https://oauth2.googleapis.com/token"
	driveFileScope  = "https://www.googleapis.com/auth/drive.file"
	// Service Accounts accessing externally created user-shared folders require full drive scope
	// unless constrained via GDRIVE_SERVICE_ACCOUNT_SCOPE to drive.file.
	driveScope      = "https://www.googleapis.com/auth/drive"
	tokenExpiryLead = 5 * time.Minute
)

// ServiceAccountKey matches Google Cloud's service account credentials JSON.
type ServiceAccountKey struct {
	Type                    string `json:"type"`
	ProjectID               string `json:"project_id"`
	PrivateKeyID            string `json:"private_key_id"`
	PrivateKey              string `json:"private_key"`
	ClientEmail             string `json:"client_email"`
	ClientID                string `json:"client_id"`
	AuthURI                 string `json:"auth_uri"`
	TokenURI                string `json:"token_uri"`
	AuthProviderX509CertURL string `json:"auth_provider_x509_cert_url"`
	ClientX509CertURL       string `json:"client_x509_cert_url"`
}

// OAuth2Credentials configures standard user OAuth2 refresh-token auth.
type OAuth2Credentials struct {
	ClientID     string
	ClientSecret string
	RefreshToken string
	TokenURI     string
}

// TokenSource provides valid OAuth2 access tokens for Google APIs with automatic caching and refresh.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
	IsConfigured() bool
}

// StaticTokenSource provides a static token (useful for mocking/testing).
type StaticTokenSource struct {
	token string
}

func NewStaticTokenSource(token string) *StaticTokenSource {
	return &StaticTokenSource{token: token}
}

func (s *StaticTokenSource) Token(ctx context.Context) (string, error) {
	if s.token == "" {
		return "", errors.New("static token source unconfigured")
	}
	return s.token, nil
}

func (s *StaticTokenSource) IsConfigured() bool {
	return s.token != ""
}

// GoogleAuthManager manages authentication via Service Account or OAuth2.
type GoogleAuthManager struct {
	mu           sync.RWMutex
	saKey        *ServiceAccountKey
	parsedRSAKey *rsa.PrivateKey
	oauthCreds   *OAuth2Credentials

	cachedToken string
	expiresAt   time.Time
	httpClient  *http.Client
}

// NewServiceAccountAuth creates an auth manager from a service account JSON string or file path.
func NewServiceAccountAuth(rawJSONOrPath string, client *http.Client) (*GoogleAuthManager, error) {
	if strings.TrimSpace(rawJSONOrPath) == "" {
		return &GoogleAuthManager{httpClient: client}, nil
	}

	raw := []byte(strings.TrimSpace(rawJSONOrPath))
	if !strings.HasPrefix(string(raw), "{") {
		// Read from file path
		fileBytes, err := os.ReadFile(string(raw))
		if err != nil {
			return nil, fmt.Errorf("read service account file: %w", err)
		}
		raw = fileBytes
	}

	var key ServiceAccountKey
	if err := json.Unmarshal(raw, &key); err != nil {
		return nil, fmt.Errorf("parse service account json: %w", err)
	}

	if key.ClientEmail == "" || key.PrivateKey == "" {
		return nil, errors.New("service account missing client_email or private_key")
	}

	block, _ := pem.Decode([]byte(key.PrivateKey))
	if block == nil {
		return nil, errors.New("failed to decode private key PEM block")
	}

	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Fallback to PKCS1
		var pkcs1Err error
		parsedKey, pkcs1Err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if pkcs1Err != nil {
			return nil, fmt.Errorf("parse rsa private key (PKCS8: %v, PKCS1: %v)", err, pkcs1Err)
		}
	}

	rsaKey, ok := parsedKey.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("service account private key is not an RSA key")
	}

	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	return &GoogleAuthManager{
		saKey:        &key,
		parsedRSAKey: rsaKey,
		httpClient:   client,
	}, nil
}

// NewOAuth2Auth creates an auth manager from OAuth2 refresh token credentials.
func NewOAuth2Auth(clientID, clientSecret, refreshToken string, client *http.Client) *GoogleAuthManager {
	return NewOAuth2AuthWithURL(clientID, clientSecret, refreshToken, defaultTokenURI, client)
}

// NewOAuth2AuthWithURL creates an auth manager with a custom token URI (e.g. for testing).
func NewOAuth2AuthWithURL(clientID, clientSecret, refreshToken, tokenURI string, client *http.Client) *GoogleAuthManager {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if clientID == "" || clientSecret == "" || refreshToken == "" {
		return &GoogleAuthManager{httpClient: client}
	}
	if tokenURI == "" {
		tokenURI = defaultTokenURI
	}
	return &GoogleAuthManager{
		oauthCreds: &OAuth2Credentials{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RefreshToken: refreshToken,
			TokenURI:     tokenURI,
		},
		httpClient: client,
	}
}

// IsConfigured returns true if either Service Account or OAuth2 is configured.
func (a *GoogleAuthManager) IsConfigured() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return (a.saKey != nil && a.parsedRSAKey != nil) ||
		(a.oauthCreds != nil && a.oauthCreds.ClientID != "" && a.oauthCreds.RefreshToken != "")
}

// InvalidateToken clears any cached access token so subsequent calls refresh cleanly.
func (a *GoogleAuthManager) InvalidateToken() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.cachedToken = ""
	a.expiresAt = time.Time{}
	a.mu.Unlock()
}

// Token returns a cached valid access token or fetches a new one.
func (a *GoogleAuthManager) Token(ctx context.Context) (string, error) {
	a.mu.RLock()
	if a.cachedToken != "" && time.Now().Add(tokenExpiryLead).Before(a.expiresAt) {
		token := a.cachedToken
		a.mu.RUnlock()
		return token, nil
	}
	a.mu.RUnlock()

	a.mu.Lock()
	defer a.mu.Unlock()

	// Double check under write lock
	if a.cachedToken != "" && time.Now().Add(tokenExpiryLead).Before(a.expiresAt) {
		return a.cachedToken, nil
	}

	if a.saKey != nil && a.parsedRSAKey != nil {
		return a.fetchServiceAccountTokenLocked(ctx)
	}

	if a.oauthCreds != nil && a.oauthCreds.ClientID != "" && a.oauthCreds.RefreshToken != "" {
		return a.fetchOAuth2TokenLocked(ctx)
	}

	return "", errors.New("gdrive: authentication unconfigured")
}

func (a *GoogleAuthManager) serviceAccountScope() string {
	if custom := strings.TrimSpace(os.Getenv("GDRIVE_SERVICE_ACCOUNT_SCOPE")); custom != "" {
		return custom
	}
	return driveScope
}

func (a *GoogleAuthManager) fetchServiceAccountTokenLocked(ctx context.Context) (string, error) {
	now := time.Now()
	tokenURI := a.saKey.TokenURI
	if tokenURI == "" {
		tokenURI = defaultTokenURI
	}

	// 1. Build JWT header and claims
	headerJSON := `{"alg":"RS256","typ":"JWT"}`
	claims := map[string]any{
		"iss":   a.saKey.ClientEmail,
		"scope": a.serviceAccountScope(),
		"aud":   tokenURI,
		"exp":   now.Add(time.Hour).Unix(),
		"iat":   now.Unix(),
	}

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal jwt claims: %w", err)
	}

	b64Header := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	b64Claims := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := b64Header + "." + b64Claims

	hashed := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.parsedRSAKey, crypto.SHA256, hashed[:])
	if err != nil {
		return "", fmt.Errorf("sign jwt: %w", err)
	}

	assertion := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	// 2. Exchange JWT for access token
	formData := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURI, strings.NewReader(formData.Encode()))
	if err != nil {
		return "", fmt.Errorf("create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("token exchange http request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", fmt.Errorf("read token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token exchange failed with status %d: %s", resp.StatusCode, string(body))
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}

	if tokenResp.AccessToken == "" {
		return "", errors.New("empty access token received from google")
	}
	if tokenResp.ExpiresIn < 0 {
		return "", errors.New("invalid token expiry received from google")
	}
	expiresIn := tokenResp.ExpiresIn
	if expiresIn == 0 {
		expiresIn = 3600
	}

	a.cachedToken = tokenResp.AccessToken
	a.expiresAt = now.Add(time.Duration(expiresIn) * time.Second)
	return a.cachedToken, nil
}

func (a *GoogleAuthManager) fetchOAuth2TokenLocked(ctx context.Context) (string, error) {
	now := time.Now()
	tokenURI := a.oauthCreds.TokenURI
	if tokenURI == "" {
		tokenURI = defaultTokenURI
	}

	formData := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {a.oauthCreds.ClientID},
		"client_secret": {a.oauthCreds.ClientSecret},
		"refresh_token": {a.oauthCreds.RefreshToken},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURI, strings.NewReader(formData.Encode()))
	if err != nil {
		return "", fmt.Errorf("create oauth refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("oauth refresh http request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", fmt.Errorf("read oauth refresh response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		errMsg := string(body)
		for _, sec := range []string{a.oauthCreds.ClientSecret, a.oauthCreds.RefreshToken} {
			if sec != "" {
				errMsg = strings.ReplaceAll(errMsg, sec, "[REDACTED]")
			}
		}
		return "", fmt.Errorf("oauth refresh failed with status %d: %s", resp.StatusCode, errMsg)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("decode oauth response: %w", err)
	}
	if tokenResp.AccessToken == "" {
		return "", errors.New("empty access token received from google oauth")
	}
	if tokenResp.ExpiresIn < 0 {
		return "", errors.New("invalid token expiry received from google oauth")
	}
	expiresIn := tokenResp.ExpiresIn
	if expiresIn == 0 {
		expiresIn = 3600
	}

	a.cachedToken = tokenResp.AccessToken
	a.expiresAt = now.Add(time.Duration(expiresIn) * time.Second)
	return a.cachedToken, nil
}
