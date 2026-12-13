// Package users implements user profile and search operations.
package users

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/auth"
	"github.com/rythnx/Veza/backend/internal/db"
)

// ErrUserNotFound is returned when a queried user does not exist.
var ErrUserNotFound = errors.New("user not found")

// Profile is the public user profile returned from search and profile endpoints.
type Profile struct {
	ID          uuid.UUID `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Tagline     string    `json:"tagline"`
	Birthday    string    `json:"birthday"`
	AvatarURL   *string   `json:"avatar_url"` // nil if no avatar set
	IsVerified  bool      `json:"is_verified"`
	CreatedAt   time.Time `json:"created_at"`
}

func (p Profile) MarshalJSON() ([]byte, error) {
	type Alias Profile
	return json.Marshal(&struct {
		Alias
		DisplayNameCamel string  `json:"displayName"`
		AvatarURLCamel   *string `json:"avatarUrl,omitempty"`
		IsVerifiedCamel  bool    `json:"isVerified"`
	}{
		Alias:            Alias(p),
		DisplayNameCamel: p.DisplayName,
		AvatarURLCamel:   p.AvatarURL,
		IsVerifiedCamel:  p.IsVerified,
	})
}

// UpdateProfileInput holds fields the user may update.
type UpdateProfileInput struct {
	DisplayName *string
	Tagline     *string
	Birthday    *string
}

// UserSettings represents persistent user client preferences and privacy configurations.
type UserSettings struct {
	Theme                  string `json:"theme"`
	AccentColor            string `json:"accent_color"`
	ChatBackground         string `json:"chat_background"`
	MessageStyle           string `json:"message_style"`
	FontSize               string `json:"font_size"`
	ChatWidth              string `json:"chat_width"`
	ChatAnimations         bool   `json:"chat_animations"`
	ReadReceipts           bool   `json:"read_receipts"`
	TypingIndicator        bool   `json:"typing_indicator"`
	LinkPreview            bool   `json:"link_preview"`
	LastSeenVisibility     string `json:"last_seen_visibility"`
	ProfilePhotoVisibility string `json:"profile_photo_visibility"`
	BioVisibility          string `json:"bio_visibility"`
	AutoDownloadPhotos     string `json:"auto_download_photos"`
	AutoDownloadVideos     string `json:"auto_download_videos"`
	AutoDownloadDocuments  string `json:"auto_download_documents"`
	AutoPlayMedia          bool   `json:"auto_play_media"`
	AutoPlayMediaCamel     bool   `json:"autoPlayMedia"`
}

// Service handles user profile operations.
type Service struct {
	db *db.DB
}

// NewService creates a users.Service.
func NewService(database *db.DB) *Service {
	return &Service{db: database}
}

// EscapeLike escapes SQL LIKE pattern wildcards: '\', '%', and '_'.
func EscapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// Search returns up to `limit` users whose username or display_name
// contains the query string (case-insensitive). The calling user is excluded.
// Enforces privacy settings (profile_photo_visibility, bio_visibility) and blocking relationships.
func (s *Service) Search(ctx context.Context, callerID uuid.UUID, query string, limit int) ([]Profile, error) {
	trimmed := strings.TrimSpace(query)
	if len(trimmed) < 2 {
		return nil, nil
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}

	pattern := "%" + EscapeLike(strings.ToLower(trimmed)) + "%"
	rows, err := s.db.QueryContext(ctx, `
		SELECT u.id, u.username, u.display_name,
		       CASE
		           WHEN EXISTS (SELECT 1 FROM blocked_users b WHERE (b.blocker_id = $1 AND b.blocked_id = u.id) OR (b.blocker_id = u.id AND b.blocked_id = $1)) THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') = 'nobody' THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') = 'contacts' AND c.id IS NULL THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') IN ('everyone', 'contacts') THEN u.tagline
		           ELSE ''
		       END AS tagline,
		       CASE
		           WHEN EXISTS (SELECT 1 FROM blocked_users b WHERE (b.blocker_id = $1 AND b.blocked_id = u.id) OR (b.blocker_id = u.id AND b.blocked_id = $1)) THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') = 'nobody' THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') = 'contacts' AND c.id IS NULL THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') IN ('everyone', 'contacts') THEN u.birthday
		           ELSE ''
		       END AS birthday,
		       CASE
		           WHEN EXISTS (SELECT 1 FROM blocked_users b WHERE (b.blocker_id = $1 AND b.blocked_id = u.id) OR (b.blocker_id = u.id AND b.blocked_id = $1)) THEN NULL
		           WHEN COALESCE(s.profile_photo_visibility, 'everyone') = 'nobody' THEN NULL
		           WHEN COALESCE(s.profile_photo_visibility, 'everyone') = 'contacts' AND c.id IS NULL THEN NULL
		           WHEN COALESCE(s.profile_photo_visibility, 'everyone') IN ('everyone', 'contacts') THEN u.avatar_file_id
		           ELSE NULL
		       END AS avatar_file_id,
		       u.is_verified, u.created_at
		FROM users u
		LEFT JOIN user_settings s ON s.user_id = u.id
		LEFT JOIN conversations c ON c.is_group = FALSE AND ((c.participant_a = $1 AND c.participant_b = u.id) OR (c.participant_a = u.id AND c.participant_b = $1))
		WHERE u.is_verified = TRUE
		  AND COALESCE(u.account_status, 'active') = 'active'
		  AND u.id <> $1
		  AND (LOWER(u.username) LIKE $2 ESCAPE '\' OR LOWER(u.display_name) LIKE $2 ESCAPE '\')
		ORDER BY
		  CASE WHEN LOWER(u.username) = LOWER($3) THEN 0 ELSE 1 END,
		  u.username
		LIMIT $4
	`, callerID, pattern, strings.ToLower(trimmed), limit)
	if err != nil {
		return nil, fmt.Errorf("users.Search: %w", err)
	}
	defer rows.Close()

	var profiles []Profile
	for rows.Next() {
		var p Profile
		var avatarFileID *uuid.UUID
		if err := rows.Scan(&p.ID, &p.Username, &p.DisplayName, &p.Tagline, &p.Birthday, &avatarFileID, &p.IsVerified, &p.CreatedAt); err != nil {
			return nil, fmt.Errorf("users.Search: scan: %w", err)
		}
		if avatarFileID != nil {
			url := fmt.Sprintf("/api/v1/files/%s", avatarFileID.String())
			p.AvatarURL = &url
		}
		profiles = append(profiles, p)
	}
	return profiles, rows.Err()
}

// GetProfile returns the profile for target userID viewed from the perspective of callerID.
// Evaluates self-view, blocking relationships, and privacy settings (profile_photo_visibility, bio_visibility).
func (s *Service) GetProfile(ctx context.Context, callerID, userID uuid.UUID) (*Profile, error) {
	var p Profile
	var avatarFileID *uuid.UUID
	err := s.db.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.display_name,
		       CASE
		           WHEN $1 = u.id THEN u.tagline
		           WHEN EXISTS (SELECT 1 FROM blocked_users b WHERE (b.blocker_id = $1 AND b.blocked_id = u.id) OR (b.blocker_id = u.id AND b.blocked_id = $1)) THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') = 'nobody' THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') = 'contacts' AND c.id IS NULL THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') IN ('everyone', 'contacts') THEN u.tagline
		           ELSE ''
		       END AS tagline,
		       CASE
		           WHEN $1 = u.id THEN u.birthday
		           WHEN EXISTS (SELECT 1 FROM blocked_users b WHERE (b.blocker_id = $1 AND b.blocked_id = u.id) OR (b.blocker_id = u.id AND b.blocked_id = $1)) THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') = 'nobody' THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') = 'contacts' AND c.id IS NULL THEN ''
		           WHEN COALESCE(s.bio_visibility, 'everyone') IN ('everyone', 'contacts') THEN u.birthday
		           ELSE ''
		       END AS birthday,
		       CASE
		           WHEN $1 = u.id THEN u.avatar_file_id
		           WHEN EXISTS (SELECT 1 FROM blocked_users b WHERE (b.blocker_id = $1 AND b.blocked_id = u.id) OR (b.blocker_id = u.id AND b.blocked_id = $1)) THEN NULL
		           WHEN COALESCE(s.profile_photo_visibility, 'everyone') = 'nobody' THEN NULL
		           WHEN COALESCE(s.profile_photo_visibility, 'everyone') = 'contacts' AND c.id IS NULL THEN NULL
		           WHEN COALESCE(s.profile_photo_visibility, 'everyone') IN ('everyone', 'contacts') THEN u.avatar_file_id
		           ELSE NULL
		       END AS avatar_file_id,
		       u.is_verified, u.created_at
		FROM users u
		LEFT JOIN user_settings s ON s.user_id = u.id
		LEFT JOIN conversations c ON c.is_group = FALSE AND ((c.participant_a = $1 AND c.participant_b = u.id) OR (c.participant_a = u.id AND c.participant_b = $1))
		WHERE u.id = $2 AND u.is_verified = TRUE AND COALESCE(u.account_status, 'active') = 'active'
	`, callerID, userID).Scan(&p.ID, &p.Username, &p.DisplayName, &p.Tagline, &p.Birthday, &avatarFileID, &p.IsVerified, &p.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("users.GetProfile: %w", err)
	}
	if avatarFileID != nil {
		url := fmt.Sprintf("/api/v1/files/%s", avatarFileID.String())
		p.AvatarURL = &url
	}
	return &p, nil
}

// UpdateProfile updates mutable profile fields for the given user.
func (s *Service) UpdateProfile(ctx context.Context, userID uuid.UUID, in UpdateProfileInput) (*Profile, error) {
	setClauses := []string{"updated_at = now()"}
	args := []any{userID}
	argIdx := 2

	if in.DisplayName != nil {
		trimmedName := strings.TrimSpace(*in.DisplayName)
		if err := auth.ValidateDisplayName(trimmedName); err != nil {
			return nil, err
		}
		setClauses = append(setClauses, fmt.Sprintf("display_name = $%d", argIdx))
		args = append(args, trimmedName)
		argIdx++
	}
	if in.Tagline != nil {
		if err := auth.ValidateTagline(*in.Tagline); err != nil {
			return nil, err
		}
		setClauses = append(setClauses, fmt.Sprintf("tagline = $%d", argIdx))
		args = append(args, *in.Tagline)
		argIdx++
	}
	if in.Birthday != nil {
		trimmedBirthday := strings.TrimSpace(*in.Birthday)
		if err := auth.ValidateBirthday(trimmedBirthday); err != nil {
			return nil, err
		}
		setClauses = append(setClauses, fmt.Sprintf("birthday = $%d", argIdx))
		args = append(args, trimmedBirthday)
		argIdx++
	}

	query := fmt.Sprintf(`
		UPDATE users SET %s
		WHERE id = $1
		RETURNING id, username, display_name, tagline, birthday, avatar_file_id, is_verified, created_at
	`, strings.Join(setClauses, ", "))

	var p Profile
	var avatarFileID *uuid.UUID
	err := s.db.QueryRowContext(ctx, query, args...).Scan(
		&p.ID, &p.Username, &p.DisplayName, &p.Tagline, &p.Birthday, &avatarFileID, &p.IsVerified, &p.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("users.UpdateProfile: %w", err)
	}
	if avatarFileID != nil {
		url := fmt.Sprintf("/api/v1/files/%s", avatarFileID.String())
		p.AvatarURL = &url
	}
	return &p, nil
}

// DefaultSettings returns initial baseline settings for a user.
func DefaultSettings() UserSettings {
	return UserSettings{
		Theme:                  "dark",
		AccentColor:            "champagne",
		ChatBackground:         "default",
		MessageStyle:           "rounded",
		FontSize:               "medium",
		ChatWidth:              "medium",
		ChatAnimations:         true,
		ReadReceipts:           true,
		TypingIndicator:        true,
		LinkPreview:            true,
		LastSeenVisibility:     "everyone",
		ProfilePhotoVisibility: "everyone",
		BioVisibility:          "everyone",
		AutoDownloadPhotos:     "wifi",
		AutoDownloadVideos:     "wifi",
		AutoDownloadDocuments:  "wifi",
		AutoPlayMedia:          true,
		AutoPlayMediaCamel:     true,
	}
}

// GetSettings retrieves the persistent settings for a user, initializing defaults if absent.
func (s *Service) GetSettings(ctx context.Context, userID uuid.UUID) (*UserSettings, error) {
	var st UserSettings
	err := s.db.QueryRowContext(ctx, `
		SELECT theme, accent_color, chat_background, message_style, font_size, chat_width,
		       chat_animations, read_receipts, typing_indicator, link_preview,
		       last_seen_visibility, profile_photo_visibility, bio_visibility,
		       auto_download_photos, auto_download_videos, auto_download_documents
		FROM user_settings WHERE user_id = $1
	`, userID).Scan(
		&st.Theme, &st.AccentColor, &st.ChatBackground, &st.MessageStyle, &st.FontSize, &st.ChatWidth,
		&st.ChatAnimations, &st.ReadReceipts, &st.TypingIndicator, &st.LinkPreview,
		&st.LastSeenVisibility, &st.ProfilePhotoVisibility, &st.BioVisibility,
		&st.AutoDownloadPhotos, &st.AutoDownloadVideos, &st.AutoDownloadDocuments,
	)
	if errors.Is(err, sql.ErrNoRows) {
		d := DefaultSettings()
		return &d, nil
	}
	if err != nil {
		return nil, fmt.Errorf("users.GetSettings: %w", err)
	}
	st.AutoPlayMedia = st.AutoDownloadPhotos != "never"
	st.AutoPlayMediaCamel = st.AutoPlayMedia
	return &st, nil
}

func normalizeVisibilitySetting(v, emptyDefault, invalidFallback string) string {
	trimmed := strings.ToLower(strings.TrimSpace(v))
	if trimmed == "" {
		return emptyDefault
	}
	switch trimmed {
	case "everyone", "contacts", "nobody":
		return trimmed
	default:
		return invalidFallback
	}
}

func normalizeDownloadSetting(v, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "always", "wifi", "never":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return fallback
	}
}

func (s *Service) UpdateSettings(ctx context.Context, userID uuid.UUID, in UserSettings) (*UserSettings, error) {
	// Normalize and validate defaults/allowlists
	switch in.Theme {
	case "dark", "light", "system":
	default:
		in.Theme = "dark"
	}
	if in.AccentColor == "" || len(in.AccentColor) > 32 {
		in.AccentColor = "champagne"
	}
	switch in.ChatBackground {
	case "default", "ribbon-wave", "midnight-mountains", "night-sky", "misty-forest", "cherry-blossoms":
	default:
		in.ChatBackground = "default"
	}
	switch in.MessageStyle {
	case "rounded", "bubble":
	default:
		in.MessageStyle = "rounded"
	}
	switch in.FontSize {
	case "small", "medium", "large":
	default:
		in.FontSize = "medium"
	}
	switch in.ChatWidth {
	case "compact", "medium", "wide":
	default:
		in.ChatWidth = "medium"
	}
	in.LastSeenVisibility = normalizeVisibilitySetting(in.LastSeenVisibility, "everyone", "nobody")
	in.ProfilePhotoVisibility = normalizeVisibilitySetting(in.ProfilePhotoVisibility, "everyone", "nobody")
	in.BioVisibility = normalizeVisibilitySetting(in.BioVisibility, "everyone", "nobody")
	in.AutoDownloadPhotos = normalizeDownloadSetting(in.AutoDownloadPhotos, "wifi")
	in.AutoDownloadVideos = normalizeDownloadSetting(in.AutoDownloadVideos, "wifi")
	in.AutoDownloadDocuments = normalizeDownloadSetting(in.AutoDownloadDocuments, "wifi")

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO user_settings (
			user_id, theme, accent_color, chat_background, message_style, font_size, chat_width,
			chat_animations, read_receipts, typing_indicator, link_preview,
			last_seen_visibility, profile_photo_visibility, bio_visibility,
			auto_download_photos, auto_download_videos, auto_download_documents, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, now()
		) ON CONFLICT (user_id) DO UPDATE SET
			theme = EXCLUDED.theme,
			accent_color = EXCLUDED.accent_color,
			chat_background = EXCLUDED.chat_background,
			message_style = EXCLUDED.message_style,
			font_size = EXCLUDED.font_size,
			chat_width = EXCLUDED.chat_width,
			chat_animations = EXCLUDED.chat_animations,
			read_receipts = EXCLUDED.read_receipts,
			typing_indicator = EXCLUDED.typing_indicator,
			link_preview = EXCLUDED.link_preview,
			last_seen_visibility = EXCLUDED.last_seen_visibility,
			profile_photo_visibility = EXCLUDED.profile_photo_visibility,
			bio_visibility = EXCLUDED.bio_visibility,
			auto_download_photos = EXCLUDED.auto_download_photos,
			auto_download_videos = EXCLUDED.auto_download_videos,
			auto_download_documents = EXCLUDED.auto_download_documents,
			updated_at = now()
	`, userID, in.Theme, in.AccentColor, in.ChatBackground, in.MessageStyle, in.FontSize, in.ChatWidth,
		in.ChatAnimations, in.ReadReceipts, in.TypingIndicator, in.LinkPreview,
		in.LastSeenVisibility, in.ProfilePhotoVisibility, in.BioVisibility,
		in.AutoDownloadPhotos, in.AutoDownloadVideos, in.AutoDownloadDocuments,
	)
	if err != nil {
		return nil, fmt.Errorf("users.UpdateSettings: %w", err)
	}
	return &in, nil
}

// UpdateSettingsFromMap merges partial setting updates (supporting both snake_case and camelCase keys).
func (s *Service) UpdateSettingsFromMap(ctx context.Context, userID uuid.UUID, updates map[string]any) (*UserSettings, error) {
	current, err := s.GetSettings(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("users.UpdateSettingsFromMap: %w", err)
	}

	for k, v := range updates {
		normalized := strings.ToLower(strings.ReplaceAll(k, "_", ""))
		switch normalized {
		case "theme":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.Theme = sVal
			}
		case "accentcolor":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.AccentColor = sVal
			}
		case "chatbackground":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.ChatBackground = sVal
			}
		case "messagestyle":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.MessageStyle = sVal
			}
		case "fontsize":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.FontSize = sVal
			}
		case "chatwidth":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.ChatWidth = sVal
			}
		case "chatanimations":
			if bVal, ok := v.(bool); ok {
				current.ChatAnimations = bVal
			}
		case "readreceipts":
			if bVal, ok := v.(bool); ok {
				current.ReadReceipts = bVal
			}
		case "typingindicator":
			if bVal, ok := v.(bool); ok {
				current.TypingIndicator = bVal
			}
		case "linkpreview":
			if bVal, ok := v.(bool); ok {
				current.LinkPreview = bVal
			}
		case "lastseenvisibility":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.LastSeenVisibility = sVal
			}
		case "profilephotovisibility":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.ProfilePhotoVisibility = sVal
			}
		case "biovisibility":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.BioVisibility = sVal
			}
		case "autodownloadphotos":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.AutoDownloadPhotos = sVal
			}
		case "autodownloadvideos":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.AutoDownloadVideos = sVal
			}
		case "autodownloaddocuments":
			if sVal, ok := v.(string); ok && sVal != "" {
				current.AutoDownloadDocuments = sVal
			}
		case "autoplaymedia":
			if bVal, ok := v.(bool); ok {
				downloadVal := "wifi"
				if !bVal {
					downloadVal = "never"
				}
				current.AutoDownloadPhotos = downloadVal
				current.AutoDownloadVideos = downloadVal
				current.AutoDownloadDocuments = downloadVal
				current.AutoPlayMedia = bVal
				current.AutoPlayMediaCamel = bVal
			}
		}
	}

	return s.UpdateSettings(ctx, userID, *current)
}

// BlockUser blocks target user.
func (s *Service) BlockUser(ctx context.Context, blockerID, blockedID uuid.UUID) error {
	if blockerID == blockedID {
		return errors.New("cannot block yourself")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO blocked_users (blocker_id, blocked_id)
		VALUES ($1, $2)
		ON CONFLICT (blocker_id, blocked_id) DO NOTHING
	`, blockerID, blockedID)
	return err
}

// UnblockUser removes a block.
func (s *Service) UnblockUser(ctx context.Context, blockerID, blockedID uuid.UUID) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM blocked_users
		WHERE blocker_id = $1 AND blocked_id = $2
	`, blockerID, blockedID)
	return err
}

// ListBlocked lists all profiles blocked by caller.
func (s *Service) ListBlocked(ctx context.Context, blockerID uuid.UUID) ([]Profile, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT u.id, u.username, u.display_name, u.tagline, u.birthday, u.avatar_file_id, u.is_verified, u.created_at
		FROM blocked_users b
		JOIN users u ON u.id = b.blocked_id
		WHERE b.blocker_id = $1
		ORDER BY b.created_at DESC
	`, blockerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var profiles []Profile
	for rows.Next() {
		var p Profile
		var avatarFileID *uuid.UUID
		if err := rows.Scan(&p.ID, &p.Username, &p.DisplayName, &p.Tagline, &p.Birthday, &avatarFileID, &p.IsVerified, &p.CreatedAt); err != nil {
			return nil, err
		}
		if avatarFileID != nil {
			url := fmt.Sprintf("/api/v1/files/%s", avatarFileID.String())
			p.AvatarURL = &url
		}
		profiles = append(profiles, p)
	}
	return profiles, rows.Err()
}

// IsBlocked returns true if either user has blocked the other.
func (s *Service) IsBlocked(ctx context.Context, userA, userB uuid.UUID) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM blocked_users
		WHERE (blocker_id = $1 AND blocked_id = $2)
		   OR (blocker_id = $2 AND blocked_id = $1)
	`, userA, userB).Scan(&count)
	return count > 0, err
}
