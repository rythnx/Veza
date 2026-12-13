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
			name:      "11. Production default rejects unconfigured localhost origin even on loopback Host",
			origin:    "http://localhost:5173",
			reqHost:   "localhost:8080",
			wantAllow: false,
		},
		{
			name:      "12. Production default rejects unconfigured 127.0.0.1 origin even on loopback Host",
			origin:    "http://127.0.0.1:5173",
			reqHost:   "127.0.0.1:8080",
			wantAllow: false,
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

func TestADV006_LoopbackRestrictedToExplicitDevMode(t *testing.T) {
	originSet := map[string]struct{}{
		"https://veza.chat": {},
	}

	// Production (allowDevLoopback=false) MUST reject arbitrary loopback ports
	if IsAllowedOriginWithMode("http://localhost:5173", originSet, "localhost:8080", false) {
		t.Fatal("production mode must not allow unconfigured http://localhost:5173")
	}
	if IsAllowedOriginWithMode("http://127.0.0.1:9999", originSet, "127.0.0.1:8080", false) {
		t.Fatal("production mode must not allow arbitrary loopback port 9999")
	}

	// Production CORSForEnv/CSRFForEnv reject unconfigured loopback origins even on loopback Host
	prodCSRF := CSRFForEnv([]string{"https://veza.chat"}, false)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	reqProd := httptest.NewRequest("POST", "/api/v1/auth/logout", strings.NewReader(`{}`))
	reqProd.Host = "localhost:8080"
	reqProd.Header.Set("Origin", "http://localhost:5173")
	recProd := httptest.NewRecorder()
	prodCSRF.ServeHTTP(recProd, reqProd)
	if recProd.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unconfigured loopback in production CSRF, got %d", recProd.Code)
	}

	// Development (allowDevLoopback=true) allows explicit dev ports on loopback but still rejects rogue unapproved ports
	if !IsAllowedOriginWithMode("http://localhost:5173", originSet, "localhost:8080", true) {
		t.Fatal("dev mode must allow http://localhost:5173 against localhost:8080")
	}
	if !IsAllowedOriginWithMode("http://127.0.0.1:5173", originSet, "127.0.0.1:8080", true) {
		t.Fatal("dev mode must allow http://127.0.0.1:5173 against 127.0.0.1:8080")
	}
	if IsAllowedOriginWithMode("http://localhost:9999", originSet, "localhost:8080", true) {
		t.Fatal("dev mode must reject arbitrary non-dev loopback port 9999 unless explicitly configured")
	}
	if IsAllowedOriginWithMode("http://localhost:5173", originSet, "veza.chat", true) {
		t.Fatal("dev mode must reject loopback origin against non-loopback production Host")
	}
}
