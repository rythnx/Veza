package users_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/users"
)

func TestProfileJSONSerialization(t *testing.T) {
	id := uuid.New()
	avatar := "/api/v1/files/abc-123"
	now := time.Now().Truncate(time.Second)

	p := users.Profile{
		ID:          id,
		Username:    "ayesha.k",
		DisplayName: "Ayesha Khan",
		Tagline:     "Design systems & typography",
		AvatarURL:   &avatar,
		IsVerified:  true,
		CreatedAt:   now,
	}

	data, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("failed to marshal Profile: %v", err)
	}

	var decoded users.Profile
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal Profile: %v", err)
	}

	if decoded.ID != id {
		t.Errorf("expected ID %s, got %s", id, decoded.ID)
	}
	if decoded.Username != "ayesha.k" {
		t.Errorf("expected username 'ayesha.k', got %s", decoded.Username)
	}
	if decoded.DisplayName != "Ayesha Khan" {
		t.Errorf("expected display_name 'Ayesha Khan', got %s", decoded.DisplayName)
	}
	if decoded.AvatarURL == nil || *decoded.AvatarURL != avatar {
		t.Errorf("expected avatar '%s', got %v", avatar, decoded.AvatarURL)
	}
	if !decoded.IsVerified {
		t.Errorf("expected is_verified = true")
	}
}

func TestProfileWithoutAvatarJSON(t *testing.T) {
	p := users.Profile{
		ID:          uuid.New(),
		Username:    "raghav.m",
		DisplayName: "Raghav Mehta",
		Tagline:     "Security",
		AvatarURL:   nil,
		IsVerified:  true,
		CreatedAt:   time.Now(),
	}

	data, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("failed to marshal Profile: %v", err)
	}

	var decoded users.Profile
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal Profile: %v", err)
	}

	if decoded.AvatarURL != nil {
		t.Errorf("expected AvatarURL to be nil, got %v", decoded.AvatarURL)
	}
}

func TestErrUserNotFound(t *testing.T) {
	if users.ErrUserNotFound.Error() != "user not found" {
		t.Errorf("expected error message 'user not found', got %s", users.ErrUserNotFound.Error())
	}
}

func TestEscapeLike(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"normal", "normal"},
		{"user%test", `user\%test`},
		{"user_test", `user\_test`},
		{`user\test`, `user\\test`},
		{`%_\`, `\%\_\\`},
	}

	for _, tt := range tests {
		got := users.EscapeLike(tt.input)
		if got != tt.expected {
			t.Errorf("EscapeLike(%q) = %q; want %q", tt.input, got, tt.expected)
		}
	}
}

func TestDefaultSettings(t *testing.T) {
	s := users.DefaultSettings()
	if s.Theme != "dark" {
		t.Errorf("expected default theme = 'dark', got %q", s.Theme)
	}
	if s.AccentColor != "champagne" {
		t.Errorf("expected default accent_color = 'champagne', got %q", s.AccentColor)
	}
	if s.LastSeenVisibility != "everyone" {
		t.Errorf("expected default last_seen_visibility = 'everyone', got %q", s.LastSeenVisibility)
	}
	if s.ProfilePhotoVisibility != "everyone" {
		t.Errorf("expected default profile_photo_visibility = 'everyone', got %q", s.ProfilePhotoVisibility)
	}
	if s.BioVisibility != "everyone" {
		t.Errorf("expected default bio_visibility = 'everyone', got %q", s.BioVisibility)
	}
}

func TestProfileUpdateValidation(t *testing.T) {
	svc := users.NewService(nil)

	// Display name too long
	longName := strings.Repeat("A", 51)
	_, err := svc.UpdateProfile(context.Background(), uuid.New(), users.UpdateProfileInput{
		DisplayName: &longName,
	})
	if err != auth.ErrInvalidDisplayName {
		t.Errorf("expected ErrInvalidDisplayName, got %v", err)
	}

	// Tagline too long (> 160)
	longTagline := strings.Repeat("T", 161)
	_, err = svc.UpdateProfile(context.Background(), uuid.New(), users.UpdateProfileInput{
		Tagline: &longTagline,
	})
	if err != auth.ErrInvalidTagline {
		t.Errorf("expected ErrInvalidTagline, got %v", err)
	}

	// Invalid birthday format
	badBirthday := "not-a-date"
	_, err = svc.UpdateProfile(context.Background(), uuid.New(), users.UpdateProfileInput{
		Birthday: &badBirthday,
	})
	if err != auth.ErrInvalidBirthday {
		t.Errorf("expected ErrInvalidBirthday, got %v", err)
	}
}
