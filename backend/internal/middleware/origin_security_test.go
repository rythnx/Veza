package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIsAllowedOrigin_SecurityScenarios(t *testing.T) {
	originSet := map[string]struct{}{
		"https://veza.chat":                     {},
		"https://app.veza.chat:8443":            {},
		"https://corp-tunnel.trycloudflare.com": {}, // explicitly configured tunnel
	}

	tests := []struct {
		name      string
		origin    string
		reqHost   string
		wantAllow bool
	}{
		{
			name:      "1. Approved production origin (exact scheme, host, port)",
			origin:    "https://veza.chat",
			reqHost:   "veza.chat",
			wantAllow: true,
		},
		{
			name:      "2. Approved production origin with custom port",
			origin:    "https://app.veza.chat:8443",
			reqHost:   "app.veza.chat:8443",
			wantAllow: true,
		},
		{
			name:      "3. Unapproved attacker origin",
			origin:    "https://evil-phishing.com",
			reqHost:   "veza.chat",
			wantAllow: false,
		},
		{
			name:      "4. Same hostname but wrong scheme (http instead of https)",
			origin:    "http://veza.chat",
			reqHost:   "veza.chat",
			wantAllow: false,
		},
		{
			name:      "5. Same hostname but wrong port (8080 instead of 8443)",
			origin:    "https://app.veza.chat:8080",
			reqHost:   "app.veza.chat:8443",
			wantAllow: false,
		},
		{
			name:      "6. Arbitrary unapproved Cloudflare tunnel is strictly rejected",
			origin:    "https://random-attacker.trycloudflare.com",
			reqHost:   "veza.chat",
			wantAllow: false,
		},
		{
			name:      "7. Explicitly configured Cloudflare tunnel is permitted",
			origin:    "https://corp-tunnel.trycloudflare.com",
			reqHost:   "corp-tunnel.trycloudflare.com",
			wantAllow: true,
		},
		{
			name:      "8. Null origin is rejected",
			origin:    "null",
			reqHost:   "veza.chat",
			wantAllow: false,
		},
		{
			name:      "9. Empty origin is rejected",
			origin:    "",
			reqHost:   "veza.chat",
			wantAllow: false,
		},
		{
			name:      "10. Malformed origin without scheme",
			origin:    "veza.chat",
			reqHost:   "veza.chat",
			wantAllow: false,
		},
		{
			name:      "11. Local development loopback origin match (localhost)",
			origin:    "http://localhost:5173",
			reqHost:   "localhost:8080",
			wantAllow: true,
		},
		{
			name:      "12. Local development loopback origin match (127.0.0.1)",
			origin:    "http://127.0.0.1:5173",
			reqHost:   "127.0.0.1:8080",
			wantAllow: true,
		},
		{
			name:      "13. Subdomain confusion attack",
			origin:    "https://veza.chat.evil.com",
			reqHost:   "veza.chat",
			wantAllow: false,
		},
		{
			name:      "14. Non-http scheme (file:// or javascript:)",
			origin:    "file:///etc/passwd",
			reqHost:   "veza.chat",
			wantAllow: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsAllowedOrigin(tt.origin, originSet, tt.reqHost)
			if got != tt.wantAllow {
				t.Errorf("IsAllowedOrigin(%q, reqHost=%q) = %v, want %v", tt.origin, tt.reqHost, got, tt.wantAllow)
			}
		})
	}
}

func TestCORS_ArbitraryCloudflareTunnelRejected(t *testing.T) {
	cors := CORS([]string{"https://veza.chat"})
	handler := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("OPTIONS", "/api/v1/auth/me", nil)
	req.Header.Set("Origin", "https://malicious-tunnel.trycloudflare.com")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	allowOrigin := rec.Header().Get("Access-Control-Allow-Origin")
	if allowOrigin != "" {
		t.Fatalf("Arbitrary Cloudflare tunnel must NOT receive CORS allow origin header, got %q", allowOrigin)
	}
}

func TestCSRF_OriginEnforcement(t *testing.T) {
	csrf := CSRF([]string{"https://veza.chat"})
	handler := csrf(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Attempt POST with unapproved Cloudflare tunnel Origin
	req := httptest.NewRequest("POST", "/api/v1/conversations", strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://unapproved.trycloudflare.com")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("Unapproved Cloudflare tunnel must be rejected with 403 Forbidden, got %d", rec.Code)
	}
}
