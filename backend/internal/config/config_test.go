package config

import (
	"os"
	"strings"
	"testing"
)

func TestConfigProductionFailsOnDefaultDatabaseURL(t *testing.T) {
	os.Setenv("ENV", "production")
	os.Setenv("DATABASE_URL", "postgres://changeme:changeme@localhost:5432/veza")
	os.Setenv("ALLOWED_ORIGINS", "https://veza.chat")
	defer func() {
		os.Unsetenv("ENV")
		os.Unsetenv("DATABASE_URL")
		os.Unsetenv("ALLOWED_ORIGINS")
	}()

	_, err := Load()
	if err == nil {
		t.Fatalf("expected Load() to fail on default DATABASE_URL in production mode")
	}
	if !strings.Contains(err.Error(), "production requires non-default DATABASE_URL") {
		t.Errorf("expected error about default DATABASE_URL, got %v", err)
	}
}

func TestConfigProductionFailsOnWildcardOrigin(t *testing.T) {
	os.Setenv("ENV", "production")
	os.Setenv("DATABASE_URL", "postgres://user:pass@db:5432/veza")
	os.Setenv("ALLOWED_ORIGINS", "*")
	defer func() {
		os.Unsetenv("ENV")
		os.Unsetenv("DATABASE_URL")
		os.Unsetenv("ALLOWED_ORIGINS")
	}()

	_, err := Load()
	if err == nil {
		t.Fatalf("expected Load() to fail on wildcard ALLOWED_ORIGINS in production mode")
	}
	if !strings.Contains(err.Error(), "cannot contain wildcard or localhost") {
		t.Errorf("expected error about wildcard origin, got %v", err)
	}
}

func TestConfigFailsOnInvalidTrustedProxies(t *testing.T) {
	os.Setenv("ENV", "development")
	os.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/veza")
	defer func() {
		os.Unsetenv("ENV")
		os.Unsetenv("DATABASE_URL")
	}()

	// Invalid IP
	os.Setenv("TRUSTED_PROXIES", "999.999.999.999")
	_, err := Load()
	os.Unsetenv("TRUSTED_PROXIES")
	if err == nil || !strings.Contains(err.Error(), "invalid IP address in TRUSTED_PROXIES") {
		t.Errorf("expected invalid IP error, got %v", err)
	}

	// Invalid CIDR
	os.Setenv("TRUSTED_PROXIES", "10.0.0.0/99")
	_, err = Load()
	os.Unsetenv("TRUSTED_PROXIES")
	if err == nil || !strings.Contains(err.Error(), "invalid CIDR in TRUSTED_PROXIES") {
		t.Errorf("expected invalid CIDR error, got %v", err)
	}
}

func TestConfigFailsOnMissingOrInvalidENV(t *testing.T) {
	os.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/veza")
	defer os.Unsetenv("DATABASE_URL")

	// Missing ENV
	os.Setenv("VEZA_SKIP_DOTENV", "1")
	defer os.Unsetenv("VEZA_SKIP_DOTENV")
	os.Unsetenv("ENV")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "ENV is required") {
		t.Fatalf("expected Load() to fail on missing ENV, got %v", err)
	}

	// Invalid ENV
	os.Unsetenv("VEZA_SKIP_DOTENV")
	os.Setenv("ENV", "staging")
	_, err = Load()
	os.Unsetenv("ENV")
	if err == nil || !strings.Contains(err.Error(), "invalid ENV") {
		t.Fatalf("expected Load() to fail on invalid ENV 'staging', got %v", err)
	}
}

func TestConfigValidDevelopmentLoad(t *testing.T) {
	os.Setenv("ENV", "development")
	os.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/veza")
	os.Setenv("ALLOWED_ORIGINS", "http://localhost:5173")
	os.Setenv("TRUSTED_PROXIES", "127.0.0.1, 10.0.0.0/8, ::1, localhost")
	defer func() {
		os.Unsetenv("ENV")
		os.Unsetenv("DATABASE_URL")
		os.Unsetenv("ALLOWED_ORIGINS")
		os.Unsetenv("TRUSTED_PROXIES")
	}()

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected successful Load() in dev, got %v", err)
	}
	if !cfg.IsDev() {
		t.Errorf("expected IsDev() to be true")
	}
	if len(cfg.TrustedProxies) != 4 {
		t.Errorf("expected 4 trusted proxies, got %d", len(cfg.TrustedProxies))
	}
}

func TestConfigProductionOutboxEncryptionKeyEnforcement(t *testing.T) {
	validDB := "postgres://app_user:strong_password_99@prod-db.internal:5432/veza"
	validOrigin := "https://veza.chat"

	// 1. Production fails when OUTBOX_ENCRYPTION_KEY is missing
	os.Setenv("ENV", "production")
	os.Setenv("DATABASE_URL", validDB)
	os.Setenv("ALLOWED_ORIGINS", validOrigin)
	os.Unsetenv("OUTBOX_ENCRYPTION_KEY")
	defer func() {
		os.Unsetenv("ENV")
		os.Unsetenv("DATABASE_URL")
		os.Unsetenv("ALLOWED_ORIGINS")
		os.Unsetenv("OUTBOX_ENCRYPTION_KEY")
	}()

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "production requires an explicit, dedicated OUTBOX_ENCRYPTION_KEY") {
		t.Fatalf("expected missing OUTBOX_ENCRYPTION_KEY error in production, got %v", err)
	}

	// 2. Production fails when OUTBOX_ENCRYPTION_KEY is too short (< 32 chars)
	os.Setenv("OUTBOX_ENCRYPTION_KEY", "short-secret-key-16b")
	_, err = Load()
	if err == nil || !strings.Contains(err.Error(), "must be at least 32 characters long") {
		t.Fatalf("expected short key error, got %v", err)
	}

	// 3. Production fails when OUTBOX_ENCRYPTION_KEY is identical to DATABASE_URL
	os.Setenv("OUTBOX_ENCRYPTION_KEY", validDB)
	_, err = Load()
	if err == nil || !strings.Contains(err.Error(), "cannot be derived from or identical to DATABASE_URL") {
		t.Fatalf("expected DATABASE_URL derivation error, got %v", err)
	}

	// 3b. Production fails when OUTBOX_ENCRYPTION_KEY is identical to SESSION_SECRET
	os.Setenv("SESSION_SECRET", "session-secret-key-32-chars-long-here")
	os.Setenv("OUTBOX_ENCRYPTION_KEY", "session-secret-key-32-chars-long-here")
	_, err = Load()
	os.Unsetenv("SESSION_SECRET")
	if err == nil || !strings.Contains(err.Error(), "cannot be derived from or identical to SESSION_SECRET") {
		t.Fatalf("expected SESSION_SECRET derivation error, got %v", err)
	}

	// 4. Production succeeds with valid high-entropy OUTBOX_ENCRYPTION_KEY >= 32 chars
	validKey := "veza-prod-outbox-secure-key-2026-v1-abcdef012345"
	os.Setenv("OUTBOX_ENCRYPTION_KEY", validKey)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected successful Load() with valid outbox key, got %v", err)
	}
	if cfg.OutboxEncryptionKey != validKey {
		t.Errorf("expected outbox key %q, got %q", validKey, cfg.OutboxEncryptionKey)
	}
}
