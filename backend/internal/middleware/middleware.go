// Package middleware provides HTTP middlewares for authentication, CORS, rate limiting, and security headers.
package middleware

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
)

type contextKey string

const (
	userContextKey           = contextKey("auth_user")
	sessionIDContextKey      = contextKey("auth_session_id")
	sessionExpiresContextKey = contextKey("auth_session_expires_at")
)

// Authenticator defines the interface needed for session validation.
type Authenticator interface {
	GetSession(ctx context.Context, token string) (*auth.User, error)
}

// SessionAuthenticator is an optional extension of Authenticator that also resolves
// the concrete database session ID and session expiration timestamp.
type SessionAuthenticator interface {
	Authenticator
	GetSessionDetails(ctx context.Context, token string) (*auth.User, uuid.UUID, time.Time, error)
}

// Authn validates session tokens and injects the authenticated User into the request context.
type Authn struct {
	auth Authenticator
}

// NewAuthn creates an Authn middleware with the given Authenticator.
func NewAuthn(a Authenticator) *Authn {
	return &Authn{auth: a}
}

// NewAuthenticator is an alias for NewAuthn for backwards compatibility.
func NewAuthenticator(a Authenticator) *Authn {
	return &Authn{auth: a}
}

// Required enforces that a valid session token is present.
func (a *Authn) Required(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := extractToken(r)
		if token == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"unauthorized: session token required"}`))
			return
		}

		var (
			user         *auth.User
			sessionID    uuid.UUID
			sessionExpAt time.Time
			err          error
		)
		if sa, ok := a.auth.(SessionAuthenticator); ok {
			user, sessionID, sessionExpAt, err = sa.GetSessionDetails(r.Context(), token)
		} else {
			user, err = a.auth.GetSession(r.Context(), token)
		}
		if err != nil || user == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"unauthorized: invalid or expired session"}`))
			return
		}

		ctx := context.WithValue(r.Context(), userContextKey, user)
		if sessionID != uuid.Nil {
			ctx = ContextWithSession(ctx, sessionID, sessionExpAt)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Optional attempts to authenticate if a token is present, but allows the request through if unauthenticated.
func (a *Authn) Optional(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := extractToken(r)
		if token != "" {
			var (
				user         *auth.User
				sessionID    uuid.UUID
				sessionExpAt time.Time
				err          error
			)
			if sa, ok := a.auth.(SessionAuthenticator); ok {
				user, sessionID, sessionExpAt, err = sa.GetSessionDetails(r.Context(), token)
			} else {
				user, err = a.auth.GetSession(r.Context(), token)
			}
			if err == nil && user != nil {
				ctx := context.WithValue(r.Context(), userContextKey, user)
				if sessionID != uuid.Nil {
					ctx = ContextWithSession(ctx, sessionID, sessionExpAt)
				}
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ContextWithUser injects the authenticated user into the context (useful for testing and internal calls).
func ContextWithUser(ctx context.Context, u *auth.User) context.Context {
	return context.WithValue(ctx, userContextKey, u)
}

// ContextWithSession injects the authenticated session ID and expiration into the context.
func ContextWithSession(ctx context.Context, sessionID uuid.UUID, expiresAt time.Time) context.Context {
	ctx = context.WithValue(ctx, sessionIDContextKey, sessionID)
	if !expiresAt.IsZero() {
		ctx = context.WithValue(ctx, sessionExpiresContextKey, expiresAt)
	}
	return ctx
}

// SessionIDFromContext retrieves the authenticated session ID from the request context, or uuid.Nil if unavailable.
func SessionIDFromContext(ctx context.Context) uuid.UUID {
	sid, ok := ctx.Value(sessionIDContextKey).(uuid.UUID)
	if !ok {
		return uuid.Nil
	}
	return sid
}

// SessionExpiresAtFromContext retrieves the session expiration time from context, or zero time if unavailable.
func SessionExpiresAtFromContext(ctx context.Context) time.Time {
	exp, ok := ctx.Value(sessionExpiresContextKey).(time.Time)
	if !ok {
		return time.Time{}
	}
	return exp
}

// UserFromContext retrieves the authenticated User from the request context.
func UserFromContext(ctx context.Context) *auth.User {
	u, ok := ctx.Value(userContextKey).(*auth.User)
	if !ok {
		return nil
	}
	return u
}

// extractToken pulls the session token from the secure veza_session cookie or Authorization header.
// Query-parameter session tokens (?token=...) are strictly disabled to prevent leakage in server/proxy logs and browser history.
func extractToken(r *http.Request) string {
	if cookie, err := r.Cookie("veza_session"); err == nil && strings.TrimSpace(cookie.Value) != "" {
		return strings.TrimSpace(cookie.Value)
	}
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	}
	return ""
}

// IsAllowedOrigin checks if an origin is strictly permitted by originSet (production default).
// Arbitrary loopback ports are never implicitly permitted outside explicit development mode.
func IsAllowedOrigin(origin string, originSet map[string]struct{}, reqHost string) bool {
	return IsAllowedOriginWithMode(origin, originSet, reqHost, false)
}

var devLoopbackPorts = map[string]bool{
	"":     true,
	"3000": true,
	"4173": true,
	"5173": true,
	"5174": true,
	"8080": true,
}

// IsAllowedOriginWithMode checks if an origin is permitted:
//  1. Matches an entry in originSet (exact scheme, host, and port).
//  2. Strictly when allowDevLoopback is true, permits explicit local development loopback origins
//     against a loopback request host on standard dev ports or matching host port.
func IsAllowedOriginWithMode(origin string, originSet map[string]struct{}, reqHost string, allowDevLoopback bool) bool {
	if origin == "" || origin == "null" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}

	// Exact match against allowed origins (scheme-aware, host-aware, and port-aware)
	for allowed := range originSet {
		if au, err := url.Parse(allowed); err == nil {
			if strings.EqualFold(u.Scheme, au.Scheme) &&
				strings.EqualFold(u.Hostname(), au.Hostname()) &&
				u.Port() == au.Port() {
				return true
			}
		}
	}

	if !allowDevLoopback {
		return false
	}

	reqHostname := reqHost
	reqPort := ""
	if h, p, err := net.SplitHostPort(reqHost); err == nil {
		reqHostname = h
		reqPort = p
	} else {
		reqHostname = strings.Trim(reqHost, "[]")
	}

	uHostname := u.Hostname()
	uPort := u.Port()

	// Strict development-only loopback exceptions (localhost / 127.0.0.1 / ::1)
	if IsLoopback(uHostname) && IsLoopback(reqHostname) {
		if devLoopbackPorts[uPort] || (reqPort != "" && uPort == reqPort) {
			return true
		}
	}

	return false
}

func IsLoopback(h string) bool {
	h = strings.Trim(strings.ToLower(h), "[]")
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// CORS sets CORS headers for the given allowed origins using strict production origin matching.
func CORS(allowedOrigins []string) func(http.Handler) http.Handler {
	return CORSForEnv(allowedOrigins, false)
}

// CORSForEnv sets CORS headers for the given allowed origins, enabling dev loopback exceptions only when allowDevLoopback is true.
// Wildcards (*) are strictly excluded when Allow-Credentials is true.
func CORSForEnv(allowedOrigins []string, allowDevLoopback bool) func(http.Handler) http.Handler {
	originSet := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		o = strings.TrimRight(strings.TrimSpace(o), "/")
		if o != "" && o != "*" {
			originSet[o] = struct{}{}
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
			if IsAllowedOriginWithMode(origin, originSet, r.Host, allowDevLoopback) && origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With, X-Veza-Client, X-Veza-View-Once-Grant")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Vary", "Origin")
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CSRF protects against cross-site request forgery on state-changing methods using strict production origin matching.
func CSRF(allowedOrigins []string) func(http.Handler) http.Handler {
	return CSRFForEnv(allowedOrigins, false)
}

// CSRFForEnv protects against cross-site request forgery on state-changing methods (POST, PUT, PATCH, DELETE).
// In cookie-authenticated architectures, it validates Origin or Referer against allowedOrigins and host.
// If both Origin and Referer are absent on a request carrying the veza_session cookie,
// it requires a custom browser header (X-Requested-With or X-Veza-Client) which browsers cannot send cross-origin
// without passing CORS preflight.
func CSRFForEnv(allowedOrigins []string, allowDevLoopback bool) func(http.Handler) http.Handler {
	originSet := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		o = strings.TrimRight(strings.TrimSpace(o), "/")
		if o != "" && o != "*" {
			originSet[o] = struct{}{}
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Safe methods do not modify server state
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
				next.ServeHTTP(w, r)
				return
			}

			// 1. Origin header validation
			origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
			if origin != "" {
				if IsAllowedOriginWithMode(origin, originSet, r.Host, allowDevLoopback) {
					next.ServeHTTP(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(`{"error":"forbidden: origin not allowed (CSRF check failed)","code":"csrf_origin_mismatch"}`))
				return
			}

			// 2. Referer header validation (fallback when Origin is omitted by browser)
			referer := strings.TrimSpace(r.Header.Get("Referer"))
			if referer != "" {
				if u, err := url.Parse(referer); err == nil {
					refOrigin := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
					if IsAllowedOriginWithMode(refOrigin, originSet, r.Host, allowDevLoopback) {
						next.ServeHTTP(w, r)
						return
					}
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(`{"error":"forbidden: referer origin not allowed (CSRF check failed)","code":"csrf_referer_mismatch"}`))
				return
			}

			// 3. Both Origin and Referer are absent:
			// If request carries browser session cookie, require custom header to prevent CSRF
			if cookie, err := r.Cookie("veza_session"); err == nil && cookie.Value != "" {
				customHeader := r.Header.Get("X-Requested-With") != "" || r.Header.Get("X-Veza-Client") != ""
				if !customHeader {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusForbidden)
					w.Write([]byte(`{"error":"forbidden: missing origin/referer or custom request header (CSRF defense)","code":"csrf_header_missing"}`))
					return
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

// BodyLimit restricts the maximum incoming request body size to maxBytes (e.g., 2MB).
// Multipart uploads skip this generic limit as upload handlers enforce their own bounded limits.
func BodyLimit(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if strings.HasPrefix(ct, "multipart/") {
				next.ServeHTTP(w, r)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			next.ServeHTTP(w, r)
		})
	}
}

// BodyLimitForUploadPaths bounds all non-upload request bodies to defaultMaxBytes (even when
// a caller spoofs Content-Type: multipart/*), skipping the smaller limit only for POST requests
// targeting explicit multipart upload endpoints that apply their own bounded MaxBytesReader.
func BodyLimitForUploadPaths(defaultMaxBytes int64, multipartUploadPaths ...string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(multipartUploadPaths)*2)
	for _, p := range multipartUploadPaths {
		trimmed := strings.TrimRight(strings.TrimSpace(p), "/")
		if trimmed == "" {
			continue
		}
		allowed[trimmed] = struct{}{}
		allowed[trimmed+"/"] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if r.Method == http.MethodPost && strings.HasPrefix(ct, "multipart/") {
				if _, ok := allowed[r.URL.Path]; ok {
					next.ServeHTTP(w, r)
					return
				}
			}
			r.Body = http.MaxBytesReader(w, r.Body, defaultMaxBytes)
			next.ServeHTTP(w, r)
		})
	}
}

// JSON sets Content-Type to application/json.
func JSON(next http.Handler) http.Handler {
	return JSONContentType(next)
}

// JSONContentType sets Content-Type to application/json.
func JSONContentType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		next.ServeHTTP(w, r)
	})
}

// SecurityHeaders applies baseline HTTP security headers including strict CSP and HSTS.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")

		// HSTS: add Strict-Transport-Security when served over HTTPS or behind TLS-terminating reverse proxy
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		}

		// Strict CSP: connect-src permits self (which allows same-origin http/https and ws/wss)
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self';")
		next.ServeHTTP(w, r)
	})
}

// ipBucket tracks request timestamps for rate limiting.
type ipBucket struct {
	timestamps []time.Time
}

// IPRateLimiter limits requests per client IP address.
type IPRateLimiter struct {
	mu             sync.Mutex
	buckets        map[string]*ipBucket
	limit          int           // max requests
	window         time.Duration // window duration
	trustedProxies []string
	trustCF        bool
}

type peerHostCtxKey struct{}

// OriginalPeerHost returns the pre-proxy-rewritten direct peer IP/host when
// TrustedRealIP wrapped the request, falling back to r.RemoteAddr.
func OriginalPeerHost(r *http.Request) string {
	if v, ok := r.Context().Value(peerHostCtxKey{}).(string); ok && v != "" {
		return v
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return strings.TrimSpace(host)
}

// NewIPRateLimiterWithOptions creates an IP rate limiter with configurable Cloudflare header trust.
func NewIPRateLimiterWithOptions(limit int, window time.Duration, trustedProxies []string, trustCF bool) *IPRateLimiter {
	l := NewIPRateLimiterWithProxies(limit, window, trustedProxies)
	l.trustCF = trustCF
	return l
}

// NewIPRateLimiter creates an in-memory sliding-window IP rate limiter.
func NewIPRateLimiter(limit int, window time.Duration) *IPRateLimiter {
	return NewIPRateLimiterWithProxies(limit, window, nil)
}

// NewIPRateLimiterWithProxies creates an in-memory sliding-window IP rate limiter with custom trusted proxies.
func NewIPRateLimiterWithProxies(limit int, window time.Duration, trustedProxies []string) *IPRateLimiter {
	limiter := &IPRateLimiter{
		buckets:        make(map[string]*ipBucket),
		limit:          limit,
		window:         window,
		trustedProxies: trustedProxies,
	}

	// Periodic cleanup of stale IPs
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		for range ticker.C {
			limiter.mu.Lock()
			now := time.Now()
			for ip, bucket := range limiter.buckets {
				var valid []time.Time
				for _, t := range bucket.timestamps {
					if now.Sub(t) < limiter.window {
						valid = append(valid, t)
					}
				}
				if len(valid) == 0 {
					delete(limiter.buckets, ip)
				} else {
					bucket.timestamps = valid
				}
			}
			limiter.mu.Unlock()
		}
	}()

	return limiter
}

// Allow reports whether a request from the given IP is allowed.
func (l *IPRateLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	bucket, exists := l.buckets[ip]
	if !exists {
		bucket = &ipBucket{}
		l.buckets[ip] = bucket
	}

	// Filter timestamps within window
	var valid []time.Time
	for _, t := range bucket.timestamps {
		if now.Sub(t) < l.window {
			valid = append(valid, t)
		}
	}

	if len(valid) >= l.limit {
		bucket.timestamps = valid
		return false
	}

	bucket.timestamps = append(valid, now)
	return true
}

// DefaultTrustedProxies defines the baseline localhost reverse proxies.
var DefaultTrustedProxies = []string{"127.0.0.1", "::1", "localhost"}

// IsTrustedProxy checks whether host is in the list of trusted proxies or CIDR blocks.
func IsTrustedProxy(host string, trustedProxies []string) bool {
	return isTrustedProxy(host, trustedProxies)
}

func isTrustedProxy(host string, trustedProxies []string) bool {
	if len(trustedProxies) == 0 {
		trustedProxies = DefaultTrustedProxies
	}
	hostIP := net.ParseIP(host)
	for _, p := range trustedProxies {
		p = strings.TrimSpace(p)
		if host == p {
			return true
		}
		// Support CIDR notation (e.g. 10.0.0.0/8, 172.16.0.0/12, 2001:db8::/32)
		if strings.Contains(p, "/") {
			if _, ipNet, err := net.ParseCIDR(p); err == nil {
				if hostIP != nil && ipNet.Contains(hostIP) {
					return true
				}
			}
		} else if hostIP != nil {
			if parsedP := net.ParseIP(p); parsedP != nil && hostIP.Equal(parsedP) {
				return true
			}
		}
	}
	return false
}

// ExtractClientIP determines the authentic client IP address.
// Security Invariants:
//  1. If the direct network connection (RemoteAddr) is NOT from a configured trusted reverse proxy,
//     the direct IP is returned unconditionally. All client-supplied forwarding headers
//     (X-Forwarded-For, X-Real-IP) are completely ignored, preventing spoofing over direct connections.
//  2. If RemoteAddr IS a trusted proxy:
//     - X-Forwarded-For is parsed from right to left (untrusted boundary traversal)
//     to prevent leftmost injection of spoofed client IPs.
//     - If X-Forwarded-For is absent, X-Real-IP is used as a fallback.
func ExtractClientIP(r *http.Request, trustedProxies []string) string {
	return ExtractClientIPWithOptions(r, trustedProxies, false)
}

// ExtractClientIPWithOptions extracts the authentic client IP and optionally
// trusts CF-Connecting-IP when RemoteAddr is a configured trusted proxy.
func ExtractClientIPWithOptions(r *http.Request, trustedProxies []string, trustCF bool) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	host = strings.TrimSpace(host)

	// Direct connection from untrusted origin: never trust forwarding headers!
	if !isTrustedProxy(host, trustedProxies) {
		return host
	}

	// RemoteAddr is a trusted proxy:
	// 0. Cloudflare edge header (authenticated reverse proxy tunnel, opt-in)
	if trustCF {
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			if net.ParseIP(cfIP) != nil {
				return cfIP
			}
		}
	}

	// 1. Parse X-Forwarded-For from right to left (traversing trusted proxy chain)
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(parts[i])
			if candidate == "" {
				continue
			}
			if !isTrustedProxy(candidate, trustedProxies) && net.ParseIP(candidate) != nil {
				return candidate
			}
		}
		// If all hops are trusted proxies, the leftmost entry is the client
		if len(parts) > 0 {
			leftmost := strings.TrimSpace(parts[0])
			if net.ParseIP(leftmost) != nil {
				return leftmost
			}
		}
	}

	// 2. Fallback to X-Real-IP if X-Forwarded-For was not provided
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
		if net.ParseIP(realIP) != nil {
			return realIP
		}
	}

	return host
}

// TrustedRealIP sets RemoteAddr to the authentic verified client IP only when
// the direct connection originates from a trusted reverse proxy, preserving
// the original direct peer host in request context for TLS proxy checks.
func TrustedRealIP(trustedProxies []string, trustCF ...bool) func(http.Handler) http.Handler {
	allowCF := len(trustCF) > 0 && trustCF[0]
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origHost, port, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				origHost = r.RemoteAddr
				port = "0"
			}
			origHost = strings.TrimSpace(origHost)
			clientIP := ExtractClientIPWithOptions(r, trustedProxies, allowCF)
			r.RemoteAddr = net.JoinHostPort(clientIP, port)
			ctx := context.WithValue(r.Context(), peerHostCtxKey{}, origHost)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RateLimit returns a middleware that limits requests per IP using default trusted proxies.
func RateLimit(limit int, window time.Duration) func(http.Handler) http.Handler {
	return RateLimitWithProxies(limit, window, nil)
}

// RateLimitWithProxies returns a rate-limiting middleware configured with specific trusted proxies.
func RateLimitWithProxies(limit int, window time.Duration, trustedProxies []string) func(http.Handler) http.Handler {
	return RateLimitWithOptions(limit, window, trustedProxies, false)
}

// RateLimitWithOptions returns a rate-limiting middleware with configurable Cloudflare header trust.
func RateLimitWithOptions(limit int, window time.Duration, trustedProxies []string, trustCF bool) func(http.Handler) http.Handler {
	limiter := NewIPRateLimiterWithOptions(limit, window, trustedProxies, trustCF)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := ExtractClientIPWithOptions(r, limiter.trustedProxies, limiter.trustCF)

			if !limiter.Allow(ip) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				w.Write([]byte(`{"error":"rate limit exceeded — try again later"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
