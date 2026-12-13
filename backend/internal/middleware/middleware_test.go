package middleware

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
)

type mockAuth struct {
	user *auth.User
	err  error
}

func (m *mockAuth) GetSession(ctx context.Context, token string) (*auth.User, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.user, nil
}

func TestAuthnRequired(t *testing.T) {
	testUser := &auth.User{
		ID:       uuid.New(),
		Username: "alice",
		Email:    "alice@example.com",
	}

	tests := []struct {
		name       string
		authHeader string
		cookieVal  string
		queryParam string
		authMock   *mockAuth
		wantStatus int
	}{
		{
			name:       "missing token",
			authHeader: "",
			authMock:   &mockAuth{user: nil},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "valid token in header",
			authHeader: "Bearer valid_token_123",
			authMock:   &mockAuth{user: testUser},
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid token in veza_session cookie",
			cookieVal:  "valid_token_123",
			authMock:   &mockAuth{user: testUser},
			wantStatus: http.StatusOK,
		},
		{
			name:       "invalid or expired session",
			authHeader: "Bearer expired_token",
			authMock:   &mockAuth{err: auth.ErrSessionNotFound},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "query param token strictly rejected",
			authHeader: "",
			queryParam: "valid_token_123",
			authMock:   &mockAuth{user: testUser},
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authn := NewAuthn(tt.authMock)
			handler := authn.Required(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				u := UserFromContext(r.Context())
				if u == nil || u.Username != "alice" {
					t.Errorf("expected user alice in context, got %v", u)
				}
				w.WriteHeader(http.StatusOK)
			}))

			url := "/test"
			if tt.queryParam != "" {
				url += "?token=" + tt.queryParam
			}
			req := httptest.NewRequest("GET", url, nil)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}
			if tt.cookieVal != "" {
				req.AddCookie(&http.Cookie{
					Name:  "veza_session",
					Value: tt.cookieVal,
				})
			}
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("expected status %d, got %d", tt.wantStatus, rec.Code)
			}
		})
	}
}

func TestSecurityHeaders(t *testing.T) {
	handler := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Plain HTTP request
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if h := rec.Header().Get("X-Content-Type-Options"); h != "nosniff" {
		t.Errorf("expected X-Content-Type-Options: nosniff, got %q", h)
	}
	if h := rec.Header().Get("X-Frame-Options"); h != "DENY" {
		t.Errorf("expected X-Frame-Options: DENY, got %q", h)
	}
	if h := rec.Header().Get("X-XSS-Protection"); h != "1; mode=block" {
		t.Errorf("expected X-XSS-Protection: 1; mode=block, got %q", h)
	}
	if h := rec.Header().Get("Referrer-Policy"); h != "strict-origin-when-cross-origin" {
		t.Errorf("expected Referrer-Policy: strict-origin-when-cross-origin, got %q", h)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Errorf("expected Content-Security-Policy header to be set")
	}
	if strings.Contains(csp, "ws: wss:") {
		t.Errorf("CSP must not contain wildcard ws: wss: in connect-src: %s", csp)
	}
	if hsts := rec.Header().Get("Strict-Transport-Security"); hsts != "" {
		t.Errorf("plain HTTP should not receive HSTS header, got %q", hsts)
	}

	// HTTPS request (via X-Forwarded-Proto)
	reqHTTPS := httptest.NewRequest("GET", "/", nil)
	reqHTTPS.Header.Set("X-Forwarded-Proto", "https")
	recHTTPS := httptest.NewRecorder()
	handler.ServeHTTP(recHTTPS, reqHTTPS)

	hsts := recHTTPS.Header().Get("Strict-Transport-Security")
	if !strings.Contains(hsts, "max-age=") {
		t.Errorf("HTTPS request must receive Strict-Transport-Security header, got %q", hsts)
	}
}

func TestExtractClientIP_EightScenarios(t *testing.T) {
	trustedProxies := []string{"127.0.0.1", "::1", "10.0.0.0/8", "192.168.1.100", "2001:db8:1::/48"}

	// 1. Direct connection with forged X-Forwarded-For
	req1 := httptest.NewRequest("GET", "/test", nil)
	req1.RemoteAddr = "203.0.113.5:12345"
	req1.Header.Set("X-Forwarded-For", "1.1.1.1, 8.8.8.8")
	if ip := ExtractClientIP(req1, trustedProxies); ip != "203.0.113.5" {
		t.Errorf("Scenario 1 failed: expected 203.0.113.5, got %s", ip)
	}

	// 2. Direct connection with forged X-Real-IP
	req2 := httptest.NewRequest("GET", "/test", nil)
	req2.RemoteAddr = "198.51.100.9:54321"
	req2.Header.Set("X-Real-IP", "9.9.9.9")
	if ip := ExtractClientIP(req2, trustedProxies); ip != "198.51.100.9" {
		t.Errorf("Scenario 2 failed: expected 198.51.100.9, got %s", ip)
	}

	// 3. Trusted Nginx proxy (e.g. 127.0.0.1 or 192.168.1.100)
	req3 := httptest.NewRequest("GET", "/test", nil)
	req3.RemoteAddr = "192.168.1.100:80"
	req3.Header.Set("X-Forwarded-For", "203.0.113.77")
	if ip := ExtractClientIP(req3, trustedProxies); ip != "203.0.113.77" {
		t.Errorf("Scenario 3 failed: expected 203.0.113.77, got %s", ip)
	}

	// 4. Multiple proxy hops: client -> Cloudflare (10.0.1.2) -> Nginx (127.0.0.1) -> VEZA
	req4 := httptest.NewRequest("GET", "/test", nil)
	req4.RemoteAddr = "127.0.0.1:8080"
	req4.Header.Set("X-Forwarded-For", "203.0.113.88, 10.0.1.2")
	if ip := ExtractClientIP(req4, trustedProxies); ip != "203.0.113.88" {
		t.Errorf("Scenario 4 failed: expected 203.0.113.88, got %s", ip)
	}

	// 5. Untrusted proxy in chain: client -> untrusted VPN (198.51.100.5) -> Nginx (127.0.0.1) -> VEZA
	// Leftmost "1.1.1.1" was forged by client to VPN. Untrusted VPN is 198.51.100.5.
	req5 := httptest.NewRequest("GET", "/test", nil)
	req5.RemoteAddr = "127.0.0.1:8080"
	req5.Header.Set("X-Forwarded-For", "1.1.1.1, 198.51.100.5")
	if ip := ExtractClientIP(req5, trustedProxies); ip != "198.51.100.5" {
		t.Errorf("Scenario 5 failed: expected 198.51.100.5 (untrusted boundary), got %s", ip)
	}

	// 6. IPv6 addresses: trusted proxy 2001:db8:1::1, client 2001:db8:99::42
	req6 := httptest.NewRequest("GET", "/test", nil)
	req6.RemoteAddr = "[2001:db8:1::1]:50000"
	req6.Header.Set("X-Forwarded-For", "2001:db8:99::42")
	if ip := ExtractClientIP(req6, trustedProxies); ip != "2001:db8:99::42" {
		t.Errorf("Scenario 6 failed: expected 2001:db8:99::42, got %s", ip)
	}

	// 7. Missing forwarding headers: direct connection has no XFF or X-Real-IP
	req7 := httptest.NewRequest("GET", "/test", nil)
	req7.RemoteAddr = "203.0.113.111:4321"
	if ip := ExtractClientIP(req7, trustedProxies); ip != "203.0.113.111" {
		t.Errorf("Scenario 7 failed: expected 203.0.113.111, got %s", ip)
	}

	// 8. Rate-limit isolation between different real client IPs via trusted proxy
	t.Run("RateLimitIsolation", func(t *testing.T) {
		limiter := RateLimitWithProxies(2, time.Minute, trustedProxies)
		handler := limiter(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		// Client A makes 2 allowed requests through proxy
		for i := 0; i < 2; i++ {
			reqA := httptest.NewRequest("GET", "/test", nil)
			reqA.RemoteAddr = "127.0.0.1:8080"
			reqA.Header.Set("X-Forwarded-For", "203.0.113.1")
			recA := httptest.NewRecorder()
			handler.ServeHTTP(recA, reqA)
			if recA.Code != http.StatusOK {
				t.Fatalf("client A request %d should have succeeded, got %d", i+1, recA.Code)
			}
		}

		// Client A's 3rd request must be blocked (HTTP 429)
		reqA3 := httptest.NewRequest("GET", "/test", nil)
		reqA3.RemoteAddr = "127.0.0.1:8080"
		reqA3.Header.Set("X-Forwarded-For", "203.0.113.1")
		recA3 := httptest.NewRecorder()
		handler.ServeHTTP(recA3, reqA3)
		if recA3.Code != http.StatusTooManyRequests {
			t.Fatalf("client A 3rd request should be 429, got %d", recA3.Code)
		}

		// Client B makes request through SAME proxy with DIFFERENT client IP — MUST SUCCEED (isolation!)
		reqB := httptest.NewRequest("GET", "/test", nil)
		reqB.RemoteAddr = "127.0.0.1:8080"
		reqB.Header.Set("X-Forwarded-For", "203.0.113.2")
		recB := httptest.NewRecorder()
		handler.ServeHTTP(recB, reqB)
		if recB.Code != http.StatusOK {
			t.Fatalf("client B should NOT be rate limited by client A's activity, got %d", recB.Code)
		}
	})
}

func TestCSRFMiddleware(t *testing.T) {
	allowedOrigins := []string{"http://localhost:5173", "https://veza.chat"}
	csrf := CSRF(allowedOrigins)

	handler := csrf(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	}))

	// 1. Safe methods (GET, OPTIONS) pass through regardless of headers
	reqGet := httptest.NewRequest("GET", "/api/v1/users/search", nil)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Errorf("GET should bypass CSRF check, got %d", recGet.Code)
	}

	reqOptions := httptest.NewRequest("OPTIONS", "/api/v1/auth/login", nil)
	recOptions := httptest.NewRecorder()
	handler.ServeHTTP(recOptions, reqOptions)
	if recOptions.Code != http.StatusOK {
		t.Errorf("OPTIONS should bypass CSRF check, got %d", recOptions.Code)
	}

	// 2. POST with approved Origin succeeds
	reqOriginOK := httptest.NewRequest("POST", "/api/v1/conversations", strings.NewReader(`{}`))
	reqOriginOK.Header.Set("Origin", "http://localhost:5173")
	recOriginOK := httptest.NewRecorder()
	handler.ServeHTTP(recOriginOK, reqOriginOK)
	if recOriginOK.Code != http.StatusOK {
		t.Errorf("POST with approved Origin should succeed, got %d", recOriginOK.Code)
	}

	// 2b. POST with loopback alias (localhost vs 127.0.0.1):
	// rejected in production default CSRF(), permitted only with explicit dev loopback mode CSRFForEnv(..., true)
	reqLoopback := httptest.NewRequest("POST", "/api/v1/conversations", strings.NewReader(`{}`))
	reqLoopback.Host = "127.0.0.1:8080"
	reqLoopback.Header.Set("Origin", "http://localhost:8080")
	recLoopbackProd := httptest.NewRecorder()
	handler.ServeHTTP(recLoopbackProd, reqLoopback)
	if recLoopbackProd.Code != http.StatusForbidden {
		t.Errorf("POST with unconfigured loopback alias Origin in production mode should be rejected 403, got %d", recLoopbackProd.Code)
	}

	devCSRFHandler := CSRFForEnv(allowedOrigins, true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	}))
	recLoopbackDev := httptest.NewRecorder()
	devCSRFHandler.ServeHTTP(recLoopbackDev, reqLoopback)
	if recLoopbackDev.Code != http.StatusOK {
		t.Errorf("POST with loopback alias Origin in explicit dev mode should succeed, got %d", recLoopbackDev.Code)
	}

	// 2c. POST with unconfigured LAN IP Origin across dev ports is rejected (HTTP 403)
	reqLAN := httptest.NewRequest("POST", "/api/v1/conversations", strings.NewReader(`{}`))
	reqLAN.Host = "172.23.252.231:8080"
	reqLAN.Header.Set("Origin", "http://172.23.252.231:5173")
	recLAN := httptest.NewRecorder()
	handler.ServeHTTP(recLAN, reqLAN)
	if recLAN.Code != http.StatusForbidden {
		t.Errorf("POST with unconfigured LAN IP Origin should be rejected 403, got %d", recLAN.Code)
	}

	// 2d. POST with arbitrary Cloudflare Quick Tunnel Origin (*.trycloudflare.com) is strictly blocked
	reqCF := httptest.NewRequest("POST", "/api/v1/conversations", strings.NewReader(`{}`))
	reqCF.Host = "localhost:8080"
	reqCF.Header.Set("Origin", "https://quiet-meadow-1234.trycloudflare.com")
	recCF := httptest.NewRecorder()
	handler.ServeHTTP(recCF, reqCF)
	if recCF.Code != http.StatusForbidden {
		t.Errorf("POST with arbitrary Cloudflare tunnel Origin should be rejected 403, got %d", recCF.Code)
	}

	// 3. POST with untrusted Origin is strictly blocked (HTTP 403 csrf_origin_mismatch)
	reqEvilOrigin := httptest.NewRequest("POST", "/api/v1/conversations", strings.NewReader(`{}`))
	reqEvilOrigin.Header.Set("Origin", "https://evil-attacker.com")
	recEvilOrigin := httptest.NewRecorder()
	handler.ServeHTTP(recEvilOrigin, reqEvilOrigin)
	if recEvilOrigin.Code != http.StatusForbidden {
		t.Errorf("POST with evil Origin should be 403, got %d", recEvilOrigin.Code)
	}
	if !strings.Contains(recEvilOrigin.Body.String(), "csrf_origin_mismatch") {
		t.Errorf("expected csrf_origin_mismatch error, got %s", recEvilOrigin.Body.String())
	}

	// 4. PUT with approved Referer succeeds
	reqRefOK := httptest.NewRequest("PUT", "/api/v1/settings", strings.NewReader(`{}`))
	reqRefOK.Header.Set("Referer", "https://veza.chat/app/settings")
	recRefOK := httptest.NewRecorder()
	handler.ServeHTTP(recRefOK, reqRefOK)
	if recRefOK.Code != http.StatusOK {
		t.Errorf("PUT with approved Referer should succeed, got %d", recRefOK.Code)
	}

	// 5. DELETE with untrusted Referer is blocked (HTTP 403 csrf_referer_mismatch)
	reqEvilRef := httptest.NewRequest("DELETE", "/api/v1/auth/sessions/sess-123", nil)
	reqEvilRef.Header.Set("Referer", "https://malicious-phishing.xyz/attack")
	recEvilRef := httptest.NewRecorder()
	handler.ServeHTTP(recEvilRef, reqEvilRef)
	if recEvilRef.Code != http.StatusForbidden {
		t.Errorf("DELETE with evil Referer should be 403, got %d", recEvilRef.Code)
	}
	if !strings.Contains(recEvilRef.Body.String(), "csrf_referer_mismatch") {
		t.Errorf("expected csrf_referer_mismatch error, got %s", recEvilRef.Body.String())
	}

	// 6. POST with matching Host (same-origin request) succeeds
	reqSameHost := httptest.NewRequest("POST", "/api/v1/auth/logout", strings.NewReader(`{}`))
	reqSameHost.Host = "veza.chat"
	reqSameHost.Header.Set("Origin", "https://veza.chat")
	recSameHost := httptest.NewRecorder()
	handler.ServeHTTP(recSameHost, reqSameHost)
	if recSameHost.Code != http.StatusOK {
		t.Errorf("POST with same-origin host should succeed, got %d", recSameHost.Code)
	}

	// 7. Cookie-authenticated request missing both Origin and Referer without custom header fails (HTTP 403 csrf_header_missing)
	reqCookieNoHeaders := httptest.NewRequest("POST", "/api/v1/auth/logout", strings.NewReader(`{}`))
	reqCookieNoHeaders.AddCookie(&http.Cookie{Name: "veza_session", Value: "valid_session_token"})
	recCookieNoHeaders := httptest.NewRecorder()
	handler.ServeHTTP(recCookieNoHeaders, reqCookieNoHeaders)
	if recCookieNoHeaders.Code != http.StatusForbidden {
		t.Errorf("Cookie request without Origin/Referer/Custom Header must fail with 403, got %d", recCookieNoHeaders.Code)
	}
	if !strings.Contains(recCookieNoHeaders.Body.String(), "csrf_header_missing") {
		t.Errorf("expected csrf_header_missing error, got %s", recCookieNoHeaders.Body.String())
	}

	// 8. Cookie-authenticated request with X-Requested-With succeeds
	reqWithXHR := httptest.NewRequest("POST", "/api/v1/auth/logout", strings.NewReader(`{}`))
	reqWithXHR.AddCookie(&http.Cookie{Name: "veza_session", Value: "valid_session_token"})
	reqWithXHR.Header.Set("X-Requested-With", "XMLHttpRequest")
	recWithXHR := httptest.NewRecorder()
	handler.ServeHTTP(recWithXHR, reqWithXHR)
	if recWithXHR.Code != http.StatusOK {
		t.Errorf("Cookie request with X-Requested-With should succeed, got %d", recWithXHR.Code)
	}

	// 9. Cookie-authenticated request with X-Veza-Client succeeds
	reqWithClient := httptest.NewRequest("POST", "/api/v1/auth/logout", strings.NewReader(`{}`))
	reqWithClient.AddCookie(&http.Cookie{Name: "veza_session", Value: "valid_session_token"})
	reqWithClient.Header.Set("X-Veza-Client", "web")
	recWithClient := httptest.NewRecorder()
	handler.ServeHTTP(recWithClient, reqWithClient)
	if recWithClient.Code != http.StatusOK {
		t.Errorf("Cookie request with X-Veza-Client should succeed, got %d", recWithClient.Code)
	}
}

func TestCORSWildcardExcluded(t *testing.T) {
	cors := CORS([]string{"*", "http://localhost:5173"})
	handler := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Preflight from untrusted origin attempting to exploit wildcard
	req := httptest.NewRequest("OPTIONS", "/api/v1/users", nil)
	req.Header.Set("Origin", "https://untrusted-attacker.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Header().Get("Access-Control-Allow-Origin") == "*" {
		t.Fatal("CORS must NEVER return wildcard * when Allow-Credentials is true")
	}
	if rec.Header().Get("Access-Control-Allow-Origin") == "https://untrusted-attacker.com" {
		t.Fatal("CORS must not allow untrusted attacker origin")
	}

	// Preflight from allowed origin
	reqAllowed := httptest.NewRequest("OPTIONS", "/api/v1/users", nil)
	reqAllowed.Header.Set("Origin", "http://localhost:5173")
	recAllowed := httptest.NewRecorder()
	handler.ServeHTTP(recAllowed, reqAllowed)

	if recAllowed.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("expected http://localhost:5173 in Allow-Origin, got %s", recAllowed.Header().Get("Access-Control-Allow-Origin"))
	}
	if recAllowed.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("expected Allow-Credentials true, got %s", recAllowed.Header().Get("Access-Control-Allow-Credentials"))
	}
}

func TestBodyLimit(t *testing.T) {
	limitMiddleware := BodyLimit(100) // 100 bytes limit
	handler := limitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write(body)
	}))

	// 1. Under limit succeeds
	smallBody := strings.Repeat("a", 50)
	reqSmall := httptest.NewRequest("POST", "/api/v1/test", strings.NewReader(smallBody))
	recSmall := httptest.NewRecorder()
	handler.ServeHTTP(recSmall, reqSmall)
	if recSmall.Code != http.StatusOK {
		t.Fatalf("expected 200 for body under limit, got %d", recSmall.Code)
	}

	// 2. Over limit fails with error
	largeBody := strings.Repeat("b", 200)
	reqLarge := httptest.NewRequest("POST", "/api/v1/test", strings.NewReader(largeBody))
	recLarge := httptest.NewRecorder()
	handler.ServeHTTP(recLarge, reqLarge)
	if recLarge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for body over limit, got %d", recLarge.Code)
	}

	// 3. Multipart content-type bypasses this limit (handled by handler-specific limits)
	reqMultipart := httptest.NewRequest("POST", "/api/v1/files/upload", strings.NewReader(largeBody))
	reqMultipart.Header.Set("Content-Type", "multipart/form-data; boundary=xyz")
	recMultipart := httptest.NewRecorder()
	handler.ServeHTTP(recMultipart, reqMultipart)
	if recMultipart.Code != http.StatusOK {
		t.Fatalf("expected multipart to bypass generic json body limit, got %d", recMultipart.Code)
	}
}

func TestBodyLimitForUploadPaths(t *testing.T) {
	limitMW := BodyLimitForUploadPaths(100, "/api/v1/files", "/api/v1/users/me/avatar")
	handler := limitMW(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	oversized := strings.Repeat("x", 250)

	// Allowed upload path with multipart POST bypasses generic 100-byte limit.
	reqAllowed := httptest.NewRequest(http.MethodPost, "/api/v1/files", strings.NewReader(oversized))
	reqAllowed.Header.Set("Content-Type", "multipart/form-data; boundary=abc")
	recAllowed := httptest.NewRecorder()
	handler.ServeHTTP(recAllowed, reqAllowed)
	if recAllowed.Code != http.StatusOK {
		t.Fatalf("expected 200 on allowed multipart upload path, got %d", recAllowed.Code)
	}

	// Non-upload multipart POST path still enforced by generic 100-byte limit.
	reqOther := httptest.NewRequest(http.MethodPost, "/api/v1/conversations", strings.NewReader(oversized))
	reqOther.Header.Set("Content-Type", "multipart/form-data; boundary=abc")
	recOther := httptest.NewRecorder()
	handler.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on non-upload multipart path, got %d", recOther.Code)
	}
}

func TestOriginalPeerHostPreservedUnderTrustedProxy(t *testing.T) {
	var seenRemote, seenPeer string
	handler := TrustedRealIP([]string{"127.0.0.1"}, true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRemote = r.RemoteAddr
		seenPeer = OriginalPeerHost(r)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.RemoteAddr = "127.0.0.1:43210"
	req.Header.Set("X-Forwarded-For", "198.51.100.42")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !strings.HasPrefix(seenRemote, "198.51.100.42:") {
		t.Fatalf("expected rewritten RemoteAddr, got %q", seenRemote)
	}
	if seenPeer != "127.0.0.1" {
		t.Fatalf("expected OriginalPeerHost 127.0.0.1, got %q", seenPeer)
	}
}
