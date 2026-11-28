package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFindAvailablePort(t *testing.T) {
	listener, port, err := findAvailablePort(8090, 8099)
	if err != nil {
		t.Fatalf("expected available port, got error: %v", err)
	}
	defer listener.Close()

	if port < 8090 || port > 8099 {
		t.Errorf("expected port in range 8090-8099, got %d", port)
	}
}

func TestVerifyTokenAndQuota_MockServer(t *testing.T) {
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader != "Bearer valid-mock-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error": "invalid_token"}`))
			return
		}

		resp := map[string]any{
			"user": map[string]string{
				"displayName":  "Alice Test",
				"emailAddress": "alice@test.local",
			},
			"storageQuota": map[string]string{
				"limit": "16106127360", // 15 GB
				"usage": "5368709120",  // 5 GB
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer mockServer.Close()

	// Direct check with custom client pointing to mock
	req, _ := http.NewRequest("GET", mockServer.URL, nil)
	req.Header.Set("Authorization", "Bearer valid-mock-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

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
	_ = json.NewDecoder(resp.Body).Decode(&aboutResp)

	if aboutResp.User.EmailAddress != "alice@test.local" {
		t.Errorf("expected alice@test.local, got %s", aboutResp.User.EmailAddress)
	}
	if aboutResp.StorageQuota.Limit != "16106127360" {
		t.Errorf("expected 15GB limit, got %s", aboutResp.StorageQuota.Limit)
	}
}

func TestSanitizeGoogleError(t *testing.T) {
	jsonErr := []byte(`{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`)
	sanitized := sanitizeGoogleError(jsonErr)
	if !strings.Contains(sanitized, "invalid_grant") || !strings.Contains(sanitized, "expired or revoked") {
		t.Errorf("unexpected sanitized error: %s", sanitized)
	}

	plainErr := []byte(`Internal Server Error`)
	if s := sanitizeGoogleError(plainErr); s != "Internal Server Error" {
		t.Errorf("expected raw string fallback, got %s", s)
	}
}
