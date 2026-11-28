package auth

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestValidateUsername(t *testing.T) {
	tests := []struct {
		username string
		valid    bool
	}{
		{"alice", true},
		{"bob_123", true},
		{"user-name", true},
		{"ab", false}, // too short (< 3)
		{"this_username_is_way_too_long_to_be_valid_123456", false}, // > 30
		{"invalid spaces", false},
		{"user@domain", false},
		{"user!name", false},
		{"user.name", false},
		{"UppercaseUser", false}, // must be lowercase
		{"-starts-with-hyphen", false},
		{"_starts_with_underscore", false},
	}

	for _, tt := range tests {
		err := ValidateUsername(tt.username)
		if (err == nil) != tt.valid {
			t.Errorf("ValidateUsername(%q) valid = %v; want %v (err = %v)", tt.username, err == nil, tt.valid, err)
		}
	}
}

func TestValidateEmail(t *testing.T) {
	tests := []struct {
		email string
		valid bool
	}{
		{"alice@example.com", true},
		{"bob.smith+tag@domain.co.uk", true},
		{"user@sub.domain.org", true},
		{"plainaddress", false},
		{"@missinguser.com", false},
		{"missingdomain@.com", false},
		{"missingdot@domain", false},
		{"two@@domain.com", false},
		{"spaces in@domain.com", false},
		{"", false},
	}

	for _, tt := range tests {
		err := ValidateEmail(tt.email)
		if (err == nil) != tt.valid {
			t.Errorf("ValidateEmail(%q) valid = %v; want %v (err = %v)", tt.email, err == nil, tt.valid, err)
		}
	}
}

func TestValidateDisplayName(t *testing.T) {
	tests := []struct {
		name  string
		valid bool
	}{
		{"Alice", true},
		{"Bob Smith", true},
		{"A", true},
		{"", false}, // empty
		{"This display name is definitely way too long because it exceeds fifty characters by a lot", false},
	}

	for _, tt := range tests {
		err := ValidateDisplayName(tt.name)
		if (err == nil) != tt.valid {
			t.Errorf("ValidateDisplayName(%q) valid = %v; want %v", tt.name, err == nil, tt.valid)
		}
	}
}

func TestValidateTagline(t *testing.T) {
	tests := []struct {
		tagline string
		valid   bool
	}{
		{"A quieter place to talk.", true},
		{"", true}, // optional
		{string(make([]byte, 160)), true},
		{string(make([]byte, 161)), false}, // > 160
	}

	for _, tt := range tests {
		err := ValidateTagline(tt.tagline)
		if (err == nil) != tt.valid {
			t.Errorf("ValidateTagline(len=%d) valid = %v; want %v", len(tt.tagline), err == nil, tt.valid)
		}
	}
}

func TestValidateBirthday(t *testing.T) {
	tests := []struct {
		birthday string
		valid    bool
	}{
		{"1990-05-15", true},
		{"2000-01-01", true},
		{"", true}, // optional
		{"not-a-date", false},
		{"05/15/1990", false},
		{"1899-12-31", false}, // before 1900
		{"2099-01-01", false}, // in the future
	}

	for _, tt := range tests {
		err := ValidateBirthday(tt.birthday)
		if (err == nil) != tt.valid {
			t.Errorf("ValidateBirthday(%q) valid = %v; want %v", tt.birthday, err == nil, tt.valid)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	tests := []struct {
		password string
		valid    bool
	}{
		{"ValidPass1", true},
		{"Strong_Secret_99", true},
		{"short1A", false},       // < 8
		{"alllowercase1", false}, // no upper
		{"ALLUPPERCASE1", false}, // no lower
		{"NoDigitsHere!", false}, // no digit
	}

	for _, tt := range tests {
		err := ValidatePassword(tt.password)
		if (err == nil) != tt.valid {
			t.Errorf("ValidatePassword(%q) valid = %v; want %v", tt.password, err == nil, tt.valid)
		}
	}
}

func TestPasswordHashingAndVerification(t *testing.T) {
	password := "SecretPass123"

	hash, err := hashPassword(password)
	if err != nil {
		t.Fatalf("hashPassword failed: %v", err)
	}

	if !verifyPassword(password, hash) {
		t.Errorf("verifyPassword failed for correct password")
	}

	if verifyPassword("WrongPassword1", hash) {
		t.Errorf("verifyPassword succeeded for incorrect password")
	}
}

func TestOTPGenerationAndVerification(t *testing.T) {
	otp, hash, err := generateOTP()
	if err != nil {
		t.Fatalf("generateOTP failed: %v", err)
	}

	if len(otp) != 6 {
		t.Errorf("OTP length = %d; want 6", len(otp))
	}

	if !verifyOTP(otp, hash) {
		t.Errorf("verifyOTP failed for correct OTP")
	}

	if verifyOTP("000000", hash) && otp != "000000" {
		t.Errorf("verifyOTP succeeded for incorrect OTP")
	}
}

func TestTokenGenerationAndHashing(t *testing.T) {
	tok1, err := generateToken()
	if err != nil {
		t.Fatalf("generateToken failed: %v", err)
	}

	tok2, err := generateToken()
	if err != nil {
		t.Fatalf("generateToken failed: %v", err)
	}

	if len(tok1) != 64 {
		t.Errorf("expected 64 hex characters, got %d", len(tok1))
	}

	if tok1 == tok2 {
		t.Errorf("generateToken produced duplicate tokens")
	}

	h1 := hashToken(tok1)
	h2 := hashToken(tok1)
	if h1 != h2 {
		t.Errorf("hashToken not deterministic: %s != %s", h1, h2)
	}

	if hashToken(tok1) == hashToken(tok2) {
		t.Errorf("hashToken produced collision for different tokens")
	}
}

func TestDummyVerifyPassword(t *testing.T) {
	dummyVerifyPassword("RandomPassword123")
}

func TestArgon2SemaphoreBounded(t *testing.T) {
	var releases []func()
	for i := 0; i < 4; i++ {
		release, err := acquireArgon2(t.Context())
		if err != nil {
			t.Fatalf("expected slot %d to be available, got error: %v", i, err)
		}
		releases = append(releases, release)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	_, err := acquireArgon2(ctx)
	if err != ErrOverloaded {
		t.Fatalf("expected ErrOverloaded when saturated, got: %v", err)
	}

	releases[0]()
	releases = releases[1:]

	rel, err := acquireArgon2(t.Context())
	if err != nil {
		t.Fatalf("expected slot to be available after release, got: %v", err)
	}
	releases = append(releases, rel)

	for _, r := range releases {
		r()
	}
}

func TestSessionCacheCleanup(t *testing.T) {
	svc := &Service{
		sessionCache: make(map[string]cachedSession),
		stopCleanup:  make(chan struct{}),
	}
	defer svc.Close()

	u1 := User{ID: uuid.New(), Username: "alice"}
	u2 := User{ID: uuid.New(), Username: "bob"}

	// Active session
	svc.sessionCache["active_hash"] = cachedSession{
		user:      u1,
		expiresAt: time.Now().Add(5 * time.Minute),
	}

	// Expired session
	svc.sessionCache["expired_hash"] = cachedSession{
		user:      u2,
		expiresAt: time.Now().Add(-1 * time.Minute),
	}

	if len(svc.sessionCache) != 2 {
		t.Fatalf("expected 2 sessions before purge, got %d", len(svc.sessionCache))
	}

	purged := svc.PurgeExpiredSessions()
	if purged != 1 {
		t.Errorf("expected 1 session purged, got %d", purged)
	}

	if len(svc.sessionCache) != 1 {
		t.Errorf("expected 1 session after purge, got %d", len(svc.sessionCache))
	}

	if _, exists := svc.sessionCache["active_hash"]; !exists {
		t.Errorf("expected active session to remain in cache")
	}
	if _, exists := svc.sessionCache["expired_hash"]; exists {
		t.Errorf("expected expired session to be deleted from cache")
	}
}
