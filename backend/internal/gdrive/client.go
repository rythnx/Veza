package gdrive

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultAPIBaseURL    = "https://www.googleapis.com"
	defaultUploadBaseURL = "https://www.googleapis.com/upload"
	folderMimeType       = "application/vnd.google-apps.folder"
	maxUploadRetries     = 3
)

// GoogleDriveProvider manages file operations on Google Drive v3 REST API.
type GoogleDriveProvider struct {
	auth          TokenSource
	baseURL       string
	uploadBaseURL string
	httpClient    *http.Client
}

// NewGoogleDriveProvider creates a provider instance.
func NewGoogleDriveProvider(auth TokenSource, customBaseURL string, client *http.Client) *GoogleDriveProvider {
	if client == nil {
		client = &http.Client{
			Timeout: 120 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 20,
				IdleConnTimeout:     90 * time.Second,
				ForceAttemptHTTP2:   true,
			},
		}
	}

	baseURL := defaultAPIBaseURL
	uploadBaseURL := defaultUploadBaseURL
	if customBaseURL != "" {
		baseURL = strings.TrimRight(customBaseURL, "/")
		uploadBaseURL = baseURL + "/upload"
	}

	return &GoogleDriveProvider{
		auth:          auth,
		baseURL:       baseURL,
		uploadBaseURL: uploadBaseURL,
		httpClient:    client,
	}
}

// IsConfigured reports whether authentication is available.
func (p *GoogleDriveProvider) IsConfigured() bool {
	return p.auth != nil && p.auth.IsConfigured()
}

// Upload streams content to Google Drive in the specified parent folder using multipart upload.
// Uses an io.Pipe with a 64 KB chunk buffer to achieve O(1) bounded memory usage regardless of file size.
func (p *GoogleDriveProvider) Upload(ctx context.Context, folderID string, filename string, mimeType string, content io.Reader, size int64) (*FileMetadata, error) {
	if !p.IsConfigured() {
		return nil, errors.New("gdrive: storage provider is unconfigured")
	}

	token, err := p.auth.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("gdrive.Upload: auth token: %w", err)
	}

	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	uploadURL := fmt.Sprintf("%s/drive/v3/files?uploadType=multipart&fields=id,name,mimeType,size,md5Checksum,createdTime,parents", p.uploadBaseURL)

	var lastErr error
	for attempt := 1; attempt <= maxUploadRetries; attempt++ {
		if attempt > 1 {
			if seeker, ok := content.(io.Seeker); ok {
				if _, err := seeker.Seek(0, io.SeekStart); err != nil {
					return nil, fmt.Errorf("gdrive.Upload: seek content for retry: %w", err)
				}
			} else {
				// Reader cannot be rewound; cannot retry
				break
			}
			// Refresh token on retry (especially after 401 token invalidation)
			if refreshedToken, tErr := p.auth.Token(ctx); tErr == nil {
				token = refreshedToken
			}
		}

		pr, pw := io.Pipe()
		mpWriter := multipart.NewWriter(pw)
		contentType := mpWriter.FormDataContentType()

		md5Hash := md5.New()
		sha256Hash := sha256.New()
		var bytesCopied int64
		pipeDone := make(chan struct{})

		go func() {
			defer close(pipeDone)
			var writeErr error
			defer func() {
				if writeErr != nil {
					_ = pw.CloseWithError(writeErr)
				} else {
					_ = pw.Close()
				}
			}()

			// Part 1: Metadata (application/json)
			metaHeader := make(textproto.MIMEHeader)
			metaHeader.Set("Content-Type", "application/json; charset=UTF-8")
			metaPart, err := mpWriter.CreatePart(metaHeader)
			if err != nil {
				writeErr = fmt.Errorf("create metadata part: %w", err)
				return
			}

			metaObj := map[string]any{"name": filename}
			if folderID != "" {
				metaObj["parents"] = []string{folderID}
			}
			if err := json.NewEncoder(metaPart).Encode(metaObj); err != nil {
				writeErr = fmt.Errorf("encode metadata: %w", err)
				return
			}

			// Part 2: Media binary content
			mediaHeader := make(textproto.MIMEHeader)
			mediaHeader.Set("Content-Type", mimeType)
			mediaPart, err := mpWriter.CreatePart(mediaHeader)
			if err != nil {
				writeErr = fmt.Errorf("create media part: %w", err)
				return
			}

			// Stream content through MultiWriter to mediaPart + hashers with 64KB buffer
			hashingWriter := io.MultiWriter(mediaPart, md5Hash, sha256Hash)
			chunkBuf := make([]byte, 64*1024)
			n, err := io.CopyBuffer(hashingWriter, content, chunkBuf)
			bytesCopied = n
			if err != nil {
				writeErr = fmt.Errorf("write media content: %w", err)
				return
			}

			if err := mpWriter.Close(); err != nil {
				writeErr = fmt.Errorf("close multipart writer: %w", err)
				return
			}
		}()

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, pr)
		if err != nil {
			_ = pr.Close()
			<-pipeDone
			return nil, fmt.Errorf("gdrive.Upload: create request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", contentType)

		resp, err := p.httpClient.Do(req)
		if err != nil {
			_ = pr.Close()
			<-pipeDone
			lastErr = fmt.Errorf("gdrive.Upload: http error: %w", err)
			select {
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			continue
		}

		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		_ = pr.Close()
		<-pipeDone

		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
			var driveFile struct {
				ID          string   `json:"id"`
				Name        string   `json:"name"`
				MimeType    string   `json:"mimeType"`
				Size        string   `json:"size"`
				MD5Checksum string   `json:"md5Checksum"`
				CreatedTime string   `json:"createdTime"`
				Parents     []string `json:"parents"`
			}
			if err := json.Unmarshal(respBody, &driveFile); err != nil {
				return nil, fmt.Errorf("gdrive.Upload: decode response: %w", err)
			}

			parsedSize, _ := strconv.ParseInt(driveFile.Size, 10, 64)
			if parsedSize == 0 {
				parsedSize = bytesCopied
			}
			if parsedSize == 0 && size > 0 {
				parsedSize = size
			}
			parsedTime, _ := time.Parse(time.RFC3339, driveFile.CreatedTime)
			if parsedTime.IsZero() {
				parsedTime = time.Now()
			}

			checksum := driveFile.MD5Checksum
			calcMD5 := hex.EncodeToString(md5Hash.Sum(nil))
			calcSHA256 := hex.EncodeToString(sha256Hash.Sum(nil))
			if checksum == "" {
				checksum = calcMD5
			}

			return &FileMetadata{
				ID:          driveFile.ID,
				Name:        driveFile.Name,
				MimeType:    driveFile.MimeType,
				SizeBytes:   parsedSize,
				Checksum:    calcSHA256, // VEZA authoritative SHA-256
				CreatedTime: parsedTime,
				Parents:     driveFile.Parents,
			}, nil
		}

		if resp.StatusCode == http.StatusUnauthorized {
			if inv, ok := p.auth.(interface{ InvalidateToken() }); ok {
				inv.InvalidateToken()
			}
		}
		lastErr = fmt.Errorf("gdrive.Upload: api status %d: %s", resp.StatusCode, string(respBody))
		// Retry on 401 (with refreshed token), 429 rate limit, or 5xx server errors
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			select {
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			continue
		}
		break
	}

	return nil, sanitizeError(lastErr, token)
}

// Download streams file content from Google Drive directly to the provided writer.
func (p *GoogleDriveProvider) Download(ctx context.Context, fileID string, w io.Writer) error {
	if !p.IsConfigured() {
		return errors.New("gdrive: storage provider is unconfigured")
	}

	token, err := p.auth.Token(ctx)
	if err != nil {
		return fmt.Errorf("gdrive.Download: auth token: %w", err)
	}

	url := fmt.Sprintf("%s/drive/v3/files/%s?alt=media", p.baseURL, url.PathEscape(fileID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("gdrive.Download: create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return sanitizeError(fmt.Errorf("gdrive.Download: http error: %w", err), token)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			if inv, ok := p.auth.(interface{ InvalidateToken() }); ok {
				inv.InvalidateToken()
			}
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return sanitizeError(fmt.Errorf("gdrive.Download: api status %d: %s", resp.StatusCode, string(respBody)), token)
	}

	buf := make([]byte, 32*1024)
	_, err = io.CopyBuffer(w, resp.Body, buf)
	return sanitizeError(err, token)
}

// Delete permanently removes an object from Google Drive.
func (p *GoogleDriveProvider) Delete(ctx context.Context, fileID string) error {
	if !p.IsConfigured() || fileID == "" {
		return nil
	}

	token, err := p.auth.Token(ctx)
	if err != nil {
		return fmt.Errorf("gdrive.Delete: auth token: %w", err)
	}

	url := fmt.Sprintf("%s/drive/v3/files/%s", p.baseURL, url.PathEscape(fileID))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		return fmt.Errorf("gdrive.Delete: create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return sanitizeError(fmt.Errorf("gdrive.Delete: http error: %w", err), token)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotFound {
		return nil
	}

	if resp.StatusCode == http.StatusUnauthorized {
		if inv, ok := p.auth.(interface{ InvalidateToken() }); ok {
			inv.InvalidateToken()
		}
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return sanitizeError(fmt.Errorf("gdrive.Delete: api status %d: %s", resp.StatusCode, string(respBody)), token)
}

// GetMetadata fetches metadata for a file or folder from Google Drive.
func (p *GoogleDriveProvider) GetMetadata(ctx context.Context, fileID string) (*FileMetadata, error) {
	if !p.IsConfigured() {
		return nil, errors.New("gdrive: storage provider is unconfigured")
	}

	token, err := p.auth.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("gdrive.GetMetadata: auth token: %w", err)
	}

	url := fmt.Sprintf("%s/drive/v3/files/%s?fields=id,name,mimeType,size,md5Checksum,createdTime,parents", p.baseURL, url.PathEscape(fileID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("gdrive.GetMetadata: create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, sanitizeError(fmt.Errorf("gdrive.GetMetadata: http error: %w", err), token)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			if inv, ok := p.auth.(interface{ InvalidateToken() }); ok {
				inv.InvalidateToken()
			}
		}
		return nil, sanitizeError(fmt.Errorf("gdrive.GetMetadata: api status %d: %s", resp.StatusCode, string(respBody)), token)
	}

	var driveFile struct {
		ID          string   `json:"id"`
		Name        string   `json:"name"`
		MimeType    string   `json:"mimeType"`
		Size        string   `json:"size"`
		MD5Checksum string   `json:"md5Checksum"`
		CreatedTime string   `json:"createdTime"`
		Parents     []string `json:"parents"`
	}
	if err := json.Unmarshal(respBody, &driveFile); err != nil {
		return nil, fmt.Errorf("gdrive.GetMetadata: decode response: %w", err)
	}

	parsedSize, _ := strconv.ParseInt(driveFile.Size, 10, 64)
	parsedTime, _ := time.Parse(time.RFC3339, driveFile.CreatedTime)

	return &FileMetadata{
		ID:          driveFile.ID,
		Name:        driveFile.Name,
		MimeType:    driveFile.MimeType,
		SizeBytes:   parsedSize,
		Checksum:    driveFile.MD5Checksum,
		CreatedTime: parsedTime,
		Parents:     driveFile.Parents,
	}, nil
}

// CreateFolder creates a folder under parentFolderID.
func (p *GoogleDriveProvider) CreateFolder(ctx context.Context, parentFolderID string, folderName string) (string, error) {
	if !p.IsConfigured() {
		return "", errors.New("gdrive: storage provider is unconfigured")
	}

	token, err := p.auth.Token(ctx)
	if err != nil {
		return "", fmt.Errorf("gdrive.CreateFolder: auth token: %w", err)
	}

	url := fmt.Sprintf("%s/drive/v3/files?fields=id,name", p.baseURL)
	payload := map[string]any{
		"name":     folderName,
		"mimeType": folderMimeType,
	}
	if parentFolderID != "" {
		payload["parents"] = []string{parentFolderID}
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("gdrive.CreateFolder: marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payloadBytes))
	if err != nil {
		return "", fmt.Errorf("gdrive.CreateFolder: create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return "", sanitizeError(fmt.Errorf("gdrive.CreateFolder: http error: %w", err), token)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return "", sanitizeError(fmt.Errorf("gdrive.CreateFolder: api status %d: %s", resp.StatusCode, string(respBody)), token)
	}

	var res struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(respBody, &res); err != nil {
		return "", fmt.Errorf("gdrive.CreateFolder: decode response: %w", err)
	}

	return res.ID, nil
}

// FindFolder searches for an existing non-trashed folder by name under parentFolderID.
func (p *GoogleDriveProvider) FindFolder(ctx context.Context, parentFolderID string, folderName string) (string, error) {
	if !p.IsConfigured() {
		return "", errors.New("gdrive: storage provider is unconfigured")
	}

	token, err := p.auth.Token(ctx)
	if err != nil {
		return "", fmt.Errorf("gdrive.FindFolder: auth token: %w", err)
	}

	escapedName := strings.ReplaceAll(strings.ReplaceAll(folderName, `\`, `\\`), `'`, `\'`)
	var query string
	if parentFolderID != "" {
		escapedParent := strings.ReplaceAll(strings.ReplaceAll(parentFolderID, `\`, `\\`), `'`, `\'`)
		query = fmt.Sprintf("'%s' in parents and name = '%s' and mimeType = '%s' and trashed = false", escapedParent, escapedName, folderMimeType)
	} else {
		query = fmt.Sprintf("name = '%s' and mimeType = '%s' and trashed = false", escapedName, folderMimeType)
	}

	reqURL := fmt.Sprintf("%s/drive/v3/files?q=%s&fields=files(id,name)&pageSize=1", p.baseURL, url.QueryEscape(query))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", fmt.Errorf("gdrive.FindFolder: create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return "", sanitizeError(fmt.Errorf("gdrive.FindFolder: http error: %w", err), token)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			if inv, ok := p.auth.(interface{ InvalidateToken() }); ok {
				inv.InvalidateToken()
			}
		}
		return "", sanitizeError(fmt.Errorf("gdrive.FindFolder: api status %d: %s", resp.StatusCode, string(respBody)), token)
	}

	var res struct {
		Files []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"files"`
	}
	if err := json.Unmarshal(respBody, &res); err != nil {
		return "", fmt.Errorf("gdrive.FindFolder: decode response: %w", err)
	}

	if len(res.Files) > 0 {
		return res.Files[0].ID, nil
	}

	return "", nil
}

// Move moves an object from currentFolderID to targetFolderID.
func (p *GoogleDriveProvider) Move(ctx context.Context, fileID string, currentFolderID string, targetFolderID string) error {
	if !p.IsConfigured() {
		return errors.New("gdrive: storage provider is unconfigured")
	}

	token, err := p.auth.Token(ctx)
	if err != nil {
		return fmt.Errorf("gdrive.Move: auth token: %w", err)
	}

	patchURL := fmt.Sprintf("%s/drive/v3/files/%s?addParents=%s&removeParents=%s",
		p.baseURL,
		url.PathEscape(fileID),
		url.QueryEscape(targetFolderID),
		url.QueryEscape(currentFolderID),
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, patchURL, nil)
	if err != nil {
		return fmt.Errorf("gdrive.Move: create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return sanitizeError(fmt.Errorf("gdrive.Move: http error: %w", err), token)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			if inv, ok := p.auth.(interface{ InvalidateToken() }); ok {
				inv.InvalidateToken()
			}
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return sanitizeError(fmt.Errorf("gdrive.Move: api status %d: %s", resp.StatusCode, string(respBody)), token)
	}

	return nil
}

// HealthCheck tests API connectivity and checks account quota.
func (p *GoogleDriveProvider) HealthCheck(ctx context.Context) (*HealthStatus, error) {
	if !p.IsConfigured() {
		return &HealthStatus{Status: "unconfigured"}, nil
	}

	token, err := p.auth.Token(ctx)
	if err != nil {
		return &HealthStatus{Status: "error"}, fmt.Errorf("gdrive.HealthCheck: auth token: %w", err)
	}

	aboutURL := fmt.Sprintf("%s/drive/v3/about?fields=user,storageQuota", p.baseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, aboutURL, nil)
	if err != nil {
		return nil, fmt.Errorf("gdrive.HealthCheck: create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return &HealthStatus{Status: "error"}, sanitizeError(fmt.Errorf("gdrive.HealthCheck: http error: %w", err), token)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			if inv, ok := p.auth.(interface{ InvalidateToken() }); ok {
				inv.InvalidateToken()
			}
		}
		return &HealthStatus{Status: "error"}, sanitizeError(fmt.Errorf("gdrive.HealthCheck: status %d: %s", resp.StatusCode, string(respBody)), token)
	}

	var about struct {
		User struct {
			EmailAddress string `json:"emailAddress"`
		} `json:"user"`
		StorageQuota struct {
			Limit string `json:"limit"`
			Usage string `json:"usage"`
		} `json:"storageQuota"`
	}
	if err := json.Unmarshal(respBody, &about); err != nil {
		return nil, fmt.Errorf("gdrive.HealthCheck: decode response: %w", err)
	}

	limit, _ := strconv.ParseInt(about.StorageQuota.Limit, 10, 64)
	usage, _ := strconv.ParseInt(about.StorageQuota.Usage, 10, 64)

	return &HealthStatus{
		Status:       "healthy",
		Email:        about.User.EmailAddress,
		StorageQuota: limit,
		StorageUsage: usage,
	}, nil
}

func sanitizeError(err error, token string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if token != "" && strings.Contains(msg, token) {
		msg = strings.ReplaceAll(msg, token, "[REDACTED]")
		return errors.New(msg)
	}
	return err
}
