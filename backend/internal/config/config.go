// Package config loads VEZA backend configuration from environment variables.
// All sensitive values must be provided through the environment; no secrets in source.
package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Config holds all runtime configuration for the VEZA backend.
type Config struct {
	// Server
	Host string
	Port int
	Env  string // "development" | "production"

	// Database (PostgreSQL)
	DatabaseURL string

	// Email (Gmail SMTP)
	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string

	// Google Drive Cloud Storage
	GDriveRootFolderName     string
	GDriveRootFolderID       string
	GDriveServiceAccountJSON string
	GDriveServiceAccountFile string
	GDriveClientID           string
	GDriveClientSecret       string
	GDriveRefreshToken       string
	GDriveAPIBaseURL         string

	// CORS — comma-separated origins allowed for CORS
	AllowedOrigins []string

	// Trusted reverse proxies for rate limiting and IP extraction (e.g. 127.0.0.1, 10.0.0.0/8)
	TrustedProxies      []string
	TrustCFConnectingIP bool

	// OTP settings
	OTPExpiryMinutes int
	OTPMaxAttempts   int

	// File upload limits
	MaxFileSizeBytes int64

	// Database auto-migration flag (default: true; set AUTO_MIGRATE=false to disable)
	AutoMigrate bool

	// Dedicated encryption key for outbox payload protection
	OutboxEncryptionKey string
}

func loadDotEnv(paths ...string) {
	if os.Getenv("VEZA_SKIP_DOTENV") == "1" {
		return
	}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				k := strings.TrimSpace(parts[0])
				v := strings.TrimSpace(parts[1])
				v = strings.Trim(v, `"'`)
				if os.Getenv(k) == "" {
					os.Setenv(k, v)
				}
			}
		}
	}
}

// Load reads configuration from environment variables.
// Returns an error if any required variable is missing or insecure in production.
func Load() (*Config, error) {
	loadDotEnv(".env", "backend/.env", "../.env", "../../.env", "../../backend/.env")
	rawEnv := strings.ToLower(strings.TrimSpace(os.Getenv("ENV")))

	cfg := &Config{
		Host:                     getEnv("HOST", "0.0.0.0"),
		Port:                     getEnvInt("PORT", 8080),
		Env:                      rawEnv,
		DatabaseURL:              requireEnv("DATABASE_URL"),
		SMTPHost:                 getEnv("SMTP_HOST", "smtp.gmail.com"),
		SMTPPort:                 getEnvInt("SMTP_PORT", 587),
		SMTPUser:                 getEnv("SMTP_USER", ""),
		SMTPPassword:             getEnv("SMTP_PASSWORD", ""),
		SMTPFrom:                 getEnv("SMTP_FROM", ""),
		GDriveRootFolderName:     getEnv("GDRIVE_ROOT_FOLDER_NAME", "Veza-Cloud"),
		GDriveRootFolderID:       getEnv("GDRIVE_ROOT_FOLDER_ID", ""),
		GDriveServiceAccountJSON: getEnv("GDRIVE_SERVICE_ACCOUNT_JSON", ""),
		GDriveServiceAccountFile: getEnv("GDRIVE_SERVICE_ACCOUNT_FILE", ""),
		GDriveClientID:           getEnv("GDRIVE_CLIENT_ID", ""),
		GDriveClientSecret:       getEnv("GDRIVE_CLIENT_SECRET", ""),
		GDriveRefreshToken:       getEnv("GDRIVE_REFRESH_TOKEN", ""),
		GDriveAPIBaseURL:         getEnv("GDRIVE_API_BASE_URL", "https://www.googleapis.com"),
		AllowedOrigins:           parseCSV(getEnv("ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:8080,http://127.0.0.1:5173,http://127.0.0.1:8080")),
		TrustedProxies:           parseCSV(getEnv("TRUSTED_PROXIES", "127.0.0.1,::1,localhost")),
		TrustCFConnectingIP:      getEnvBool("TRUST_CF_CONNECTING_IP", false),
		OTPExpiryMinutes:         getEnvInt("OTP_EXPIRY_MINUTES", 10),
		OTPMaxAttempts:           getEnvInt("OTP_MAX_ATTEMPTS", 5),
		MaxFileSizeBytes:         int64(getEnvInt("MAX_FILE_SIZE_MB", 100)) * 1024 * 1024,
		AutoMigrate:              getEnvBool("AUTO_MIGRATE", true),
		OutboxEncryptionKey:      getEnv("OUTBOX_ENCRYPTION_KEY", getEnv("SESSION_SECRET", getEnv("DATABASE_URL", "veza-default-outbox-secret-key-32b"))),
	}

	var errs []string

	// Require explicit ENV setting: do not silently default to development mode
	if rawEnv == "" {
		errs = append(errs, "ENV is required: must be explicitly set to 'production' or 'development'")
	} else if rawEnv != "production" && rawEnv != "development" {
		errs = append(errs, fmt.Sprintf("invalid ENV %q: must be explicitly 'production' or 'development'", rawEnv))
	}

	if cfg.SMTPFrom == "" && cfg.SMTPUser != "" {
		cfg.SMTPFrom = cfg.SMTPUser
	}

	if cfg.DatabaseURL == "" {
		errs = append(errs, "DATABASE_URL is required")
	}
	if cfg.OTPExpiryMinutes <= 0 {
		errs = append(errs, "OTP_EXPIRY_MINUTES must be positive")
	}
	if cfg.OTPMaxAttempts <= 0 {
		errs = append(errs, "OTP_MAX_ATTEMPTS must be positive")
	}
	if cfg.MaxFileSizeBytes <= 0 {
		errs = append(errs, "MAX_FILE_SIZE_MB must be positive")
	}

	// Validate TrustedProxies CIDR ranges and individual IP addresses
	for _, p := range cfg.TrustedProxies {
		if p == "localhost" {
			continue
		}
		if strings.Contains(p, "/") {
			if _, _, err := net.ParseCIDR(p); err != nil {
				errs = append(errs, fmt.Sprintf("invalid CIDR in TRUSTED_PROXIES: %s", p))
			}
		} else {
			if net.ParseIP(p) == nil {
				errs = append(errs, fmt.Sprintf("invalid IP address in TRUSTED_PROXIES: %s", p))
			}
		}
	}

	// Fail-safe validation for production deployments
	if cfg.Env == "production" {
		if strings.Contains(cfg.DatabaseURL, "changeme") {
			errs = append(errs, "production requires non-default DATABASE_URL credentials")
		}
		if len(cfg.AllowedOrigins) == 0 {
			errs = append(errs, "production requires explicit non-empty ALLOWED_ORIGINS")
		}
		for _, origin := range cfg.AllowedOrigins {
			if origin == "*" || strings.Contains(origin, "localhost") || strings.Contains(origin, "127.0.0.1") || strings.Contains(origin, "[::1]") {
				errs = append(errs, fmt.Sprintf("production ALLOWED_ORIGINS cannot contain wildcard or localhost: %s", origin))
			}
		}
		rawOutboxKey := os.Getenv("OUTBOX_ENCRYPTION_KEY")
		if rawOutboxKey == "" {
			errs = append(errs, "production requires an explicit, dedicated OUTBOX_ENCRYPTION_KEY environment variable (minimum 32 characters)")
		} else if len(rawOutboxKey) < 32 {
			errs = append(errs, "production OUTBOX_ENCRYPTION_KEY must be at least 32 characters long")
		} else if rawOutboxKey == "veza-default-outbox-secret-key-32b" {
			errs = append(errs, "production OUTBOX_ENCRYPTION_KEY cannot use the development default key")
		} else if rawOutboxKey == cfg.DatabaseURL {
			errs = append(errs, "production OUTBOX_ENCRYPTION_KEY cannot be derived from or identical to DATABASE_URL")
		} else if sessSec := os.Getenv("SESSION_SECRET"); sessSec != "" && rawOutboxKey == sessSec {
			errs = append(errs, "production OUTBOX_ENCRYPTION_KEY cannot be derived from or identical to SESSION_SECRET")
		}
	}

	if len(errs) > 0 {
		return nil, fmt.Errorf("config errors: %s", strings.Join(errs, "; "))
	}

	return cfg, nil
}

// IsDev returns true when running in development mode.
func (c *Config) IsDev() bool {
	return c.Env == "development"
}

// IsProduction returns true when running in production mode.
func (c *Config) IsProduction() bool {
	return c.Env == "production"
}

// IsGDriveConfigured reports whether Google Drive credentials are set in configuration.
func (c *Config) IsGDriveConfigured() bool {
	if c.GDriveServiceAccountJSON != "" || c.GDriveServiceAccountFile != "" {
		return true
	}
	if c.GDriveClientID != "" && c.GDriveClientSecret != "" && c.GDriveRefreshToken != "" {
		return true
	}
	return false
}

// Addr returns the full bind address (host:port).
func (c *Config) Addr() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

func requireEnv(key string) string {
	v := os.Getenv(key)
	return v // validation happens in Load()
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	if v := strings.ToLower(strings.TrimSpace(os.Getenv(key))); v != "" {
		return v == "true" || v == "1" || v == "yes"
	}
	return fallback
}

func parseCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
