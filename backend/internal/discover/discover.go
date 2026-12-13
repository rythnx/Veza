// Package discover implements discovery feeds, recommendation ranking,
// community discovery, unified search, and privacy/reporting controls.
package discover

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/db"
	"github.com/rythnx/Veza/backend/internal/users"
)

// ErrInvalidReport is returned when required report parameters are missing.
var ErrInvalidReport = errors.New("report reason is required")

// DiscoverPerson represents a recommended or searched user.
type DiscoverPerson struct {
	ID                uuid.UUID  `json:"id"`
	Username          string     `json:"username"`
	DisplayName       string     `json:"display_name"`
	Tagline           string     `json:"tagline"`
	AvatarURL         *string    `json:"avatar_url,omitempty"`
	AvatarFileID      *uuid.UUID `json:"avatar_file_id,omitempty"`
	IsVerified        bool       `json:"is_verified"`
	Interests         []string   `json:"interests"`
	MutualGroupsCount int        `json:"mutual_groups_count"`
	MatchReason       string     `json:"match_reason"`
	CreatedAt         time.Time  `json:"created_at"`
}

// DiscoverGroup represents a public community or group open for discovery.
type DiscoverGroup struct {
	ID           uuid.UUID  `json:"id"`
	Title        string     `json:"title"`
	Description  string     `json:"description"`
	AvatarURL    *string    `json:"avatar_url,omitempty"`
	AvatarFileID *uuid.UUID `json:"avatar_file_id,omitempty"`
	MemberCount  int        `json:"member_count"`
	MemberLimit  int        `json:"member_limit"`
	IsPublic     bool       `json:"is_public"`
	IsMember     bool       `json:"is_member"`
	CreatedAt    time.Time  `json:"created_at"`
}

// SearchResults aggregates discover search output.
type SearchResults struct {
	People []DiscoverPerson `json:"people"`
	Groups []DiscoverGroup  `json:"groups"`
}

// Preferences holds user discovery and privacy controls.
type Preferences struct {
	IsDiscoverable bool     `json:"is_discoverable"`
	Interests      []string `json:"interests"`
}

// Service manages discovery, recommendations, and reporting.
type Service struct {
	db *db.DB
}

// NewService creates a discover.Service.
func NewService(database *db.DB) *Service {
	return &Service{db: database}
}

// splitInterests parses comma- or semicolon-delimited interest tags into a clean string slice.
func splitInterests(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';'
	})
	res := make([]string, 0, len(parts))
	for _, p := range parts {
		cleaned := strings.TrimSpace(p)
		if cleaned != "" {
			res = append(res, cleaned)
		}
	}
	return res
}

// joinInterests formats an interest slice for database storage.
func joinInterests(tags []string) string {
	res := make([]string, 0, len(tags))
	seen := make(map[string]bool)
	for _, t := range tags {
		cleaned := strings.TrimSpace(t)
		if cleaned != "" && !seen[strings.ToLower(cleaned)] {
			seen[strings.ToLower(cleaned)] = true
			res = append(res, cleaned)
		}
	}
	return strings.Join(res, ", ")
}

// GetDiscoverPeople returns ranked user recommendations excluding self, blocked, hidden, and non-discoverable accounts.
func (s *Service) GetDiscoverPeople(ctx context.Context, callerID uuid.UUID, limit, offset int) ([]DiscoverPerson, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}

	// 1. Fetch caller's interests to match against target users
	var callerInterestsRaw string
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(interests, '') FROM users WHERE id = $1`, callerID).Scan(&callerInterestsRaw); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("GetDiscoverPeople: caller interests: %w", err)
	}
	callerInterests := splitInterests(callerInterestsRaw)
	callerInterestMap := make(map[string]bool)
	for _, ci := range callerInterests {
		callerInterestMap[strings.ToLower(ci)] = true
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT
			u.id, u.username,
			u.display_name,
			CASE
				WHEN COALESCE(s.bio_visibility, 'everyone') = 'nobody' THEN ''
				WHEN COALESCE(s.bio_visibility, 'everyone') = 'contacts' AND c.id IS NULL THEN ''
				WHEN COALESCE(s.bio_visibility, 'everyone') IN ('everyone', 'contacts') THEN COALESCE(u.tagline, '')
				ELSE ''
			END AS tagline,
			CASE
				WHEN COALESCE(s.profile_photo_visibility, 'everyone') = 'nobody' THEN NULL
				WHEN COALESCE(s.profile_photo_visibility, 'everyone') = 'contacts' AND c.id IS NULL THEN NULL
				WHEN COALESCE(s.profile_photo_visibility, 'everyone') IN ('everyone', 'contacts') THEN u.avatar_file_id
				ELSE NULL
			END AS avatar_file_id,
			u.is_verified, COALESCE(u.interests, ''), u.created_at,
			(
				SELECT COUNT(*)
				FROM conversation_participants cp1
				JOIN conversation_participants cp2 ON cp1.conversation_id = cp2.conversation_id
				WHERE cp1.user_id = $1 AND cp2.user_id = u.id
			) AS mutual_count
		FROM users u
		LEFT JOIN user_settings s ON s.user_id = u.id
		LEFT JOIN conversations c ON c.is_group = FALSE AND ((c.participant_a = $1 AND c.participant_b = u.id) OR (c.participant_a = u.id AND c.participant_b = $1))
		WHERE u.id <> $1
		  AND u.is_discoverable = TRUE
		  AND u.is_verified = TRUE
		  AND COALESCE(u.account_status, 'active') = 'active'
		  AND NOT EXISTS (
			  SELECT 1 FROM blocked_users b
			  WHERE (b.blocker_id = $1 AND b.blocked_id = u.id)
			     OR (b.blocker_id = u.id AND b.blocked_id = $1)
		  )
		  AND NOT EXISTS (
			  SELECT 1 FROM hidden_recommendations hr
			  WHERE hr.user_id = $1 AND hr.target_user_id = u.id
		  )
		ORDER BY mutual_count DESC, u.created_at DESC
		LIMIT $2 OFFSET $3
	`, callerID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("GetDiscoverPeople: %w", err)
	}
	defer rows.Close()

	var people []DiscoverPerson
	for rows.Next() {
		var p DiscoverPerson
		var rawInterests string
		if err := rows.Scan(
			&p.ID, &p.Username, &p.DisplayName, &p.Tagline, &p.AvatarFileID,
			&p.IsVerified, &rawInterests, &p.CreatedAt, &p.MutualGroupsCount,
		); err != nil {
			return nil, fmt.Errorf("GetDiscoverPeople: scan: %w", err)
		}

		if p.AvatarFileID != nil {
			url := fmt.Sprintf("/api/v1/files/%s", p.AvatarFileID.String())
			p.AvatarURL = &url
		}

		p.Interests = splitInterests(rawInterests)

		// Compute match reason
		var sharedInterests []string
		for _, ti := range p.Interests {
			if callerInterestMap[strings.ToLower(ti)] {
				sharedInterests = append(sharedInterests, ti)
			}
		}

		if len(sharedInterests) > 0 {
			if len(sharedInterests) == 1 {
				p.MatchReason = fmt.Sprintf("Shares interest in %s", sharedInterests[0])
			} else {
				p.MatchReason = fmt.Sprintf("Shares %d common interests (%s)", len(sharedInterests), strings.Join(sharedInterests, ", "))
			}
		} else if p.MutualGroupsCount > 0 {
			if p.MutualGroupsCount == 1 {
				p.MatchReason = "Member of 1 mutual community"
			} else {
				p.MatchReason = fmt.Sprintf("Member of %d mutual communities", p.MutualGroupsCount)
			}
		} else if p.IsVerified {
			p.MatchReason = "Verified community member"
		} else {
			p.MatchReason = "Suggested for you"
		}

		people = append(people, p)
	}

	return people, rows.Err()
}

// GetDiscoverGroups returns public groups/communities available for joining.
func (s *Service) GetDiscoverGroups(ctx context.Context, callerID uuid.UUID, limit, offset int) ([]DiscoverGroup, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT
			c.id, c.title, COALESCE(c.description, ''), c.avatar_file_id,
			(SELECT COUNT(*) FROM conversation_participants cp WHERE cp.conversation_id = c.id) AS member_count,
			COALESCE(c.member_limit, 200), c.is_public, c.created_at,
			EXISTS (SELECT 1 FROM conversation_participants cp WHERE cp.conversation_id = c.id AND cp.user_id = $1) AS is_member
		FROM conversations c
		WHERE c.is_group = TRUE
		  AND c.is_public = TRUE
		  AND NOT EXISTS (
			  SELECT 1 FROM conversation_participants cp WHERE cp.conversation_id = c.id AND cp.user_id = $1
		  )
		ORDER BY member_count DESC, c.created_at DESC
		LIMIT $2 OFFSET $3
	`, callerID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("GetDiscoverGroups: %w", err)
	}
	defer rows.Close()

	var groups []DiscoverGroup
	for rows.Next() {
		var g DiscoverGroup
		if err := rows.Scan(
			&g.ID, &g.Title, &g.Description, &g.AvatarFileID,
			&g.MemberCount, &g.MemberLimit, &g.IsPublic, &g.CreatedAt, &g.IsMember,
		); err != nil {
			return nil, fmt.Errorf("GetDiscoverGroups: scan: %w", err)
		}
		if g.AvatarFileID != nil {
			url := fmt.Sprintf("/api/v1/files/%s", g.AvatarFileID.String())
			g.AvatarURL = &url
		}
		groups = append(groups, g)
	}

	return groups, rows.Err()
}

// SearchAll searches discoverable users and public communities.
func (s *Service) SearchAll(ctx context.Context, callerID uuid.UUID, query, category string, limit, offset int) (*SearchResults, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}

	trimmed := strings.TrimSpace(query)
	results := &SearchResults{
		People: []DiscoverPerson{},
		Groups: []DiscoverGroup{},
	}

	category = strings.ToLower(strings.TrimSpace(category))
	searchPeople := category == "" || category == "all" || category == "people"
	searchGroups := category == "" || category == "all" || category == "groups"
	likePattern := "%" + users.EscapeLike(strings.ToLower(trimmed)) + "%"

	if searchPeople {
		rows, err := s.db.QueryContext(ctx, `
			SELECT
				u.id, u.username, u.display_name,
				CASE
					WHEN COALESCE(s.bio_visibility, 'everyone') = 'nobody' THEN ''
					WHEN COALESCE(s.bio_visibility, 'everyone') = 'contacts' AND c.id IS NULL THEN ''
					WHEN COALESCE(s.bio_visibility, 'everyone') IN ('everyone', 'contacts') THEN COALESCE(u.tagline, '')
					ELSE ''
				END AS tagline,
				CASE
					WHEN COALESCE(s.profile_photo_visibility, 'everyone') = 'nobody' THEN NULL
					WHEN COALESCE(s.profile_photo_visibility, 'everyone') = 'contacts' AND c.id IS NULL THEN NULL
					WHEN COALESCE(s.profile_photo_visibility, 'everyone') IN ('everyone', 'contacts') THEN u.avatar_file_id
					ELSE NULL
				END AS avatar_file_id,
				u.is_verified, COALESCE(u.interests, ''), u.created_at,
				(
					SELECT COUNT(*)
					FROM conversation_participants cp1
					JOIN conversation_participants cp2 ON cp1.conversation_id = cp2.conversation_id
					WHERE cp1.user_id = $1 AND cp2.user_id = u.id
				) AS mutual_count
			FROM users u
			LEFT JOIN user_settings s ON s.user_id = u.id
			LEFT JOIN conversations c ON c.is_group = FALSE AND ((c.participant_a = $1 AND c.participant_b = u.id) OR (c.participant_a = u.id AND c.participant_b = $1))
			WHERE u.id <> $1
			  AND u.is_discoverable = TRUE
			  AND u.is_verified = TRUE
			  AND COALESCE(u.account_status, 'active') = 'active'
			  AND (
				  $2 = '' OR
				  LOWER(u.username) LIKE $3 ESCAPE '\' OR
				  LOWER(u.display_name) LIKE $3 ESCAPE '\' OR
				  LOWER(u.interests) LIKE $3 ESCAPE '\' OR
				  ((COALESCE(s.bio_visibility, 'everyone') = 'everyone' OR (COALESCE(s.bio_visibility, 'everyone') = 'contacts' AND c.id IS NOT NULL)) AND LOWER(u.tagline) LIKE $3 ESCAPE '\')
			  )
			  AND NOT EXISTS (
				  SELECT 1 FROM blocked_users b
				  WHERE (b.blocker_id = $1 AND b.blocked_id = u.id)
				     OR (b.blocker_id = u.id AND b.blocked_id = $1)
			  )
			ORDER BY mutual_count DESC, u.created_at DESC
			LIMIT $4 OFFSET $5
		`, callerID, trimmed, likePattern, limit, offset)
		if err != nil {
			return nil, fmt.Errorf("SearchAll people query: %w", err)
		}
		for rows.Next() {
			var p DiscoverPerson
			var rawInterests string
			if err := rows.Scan(
				&p.ID, &p.Username, &p.DisplayName, &p.Tagline, &p.AvatarFileID,
				&p.IsVerified, &rawInterests, &p.CreatedAt, &p.MutualGroupsCount,
			); err != nil {
				rows.Close()
				return nil, fmt.Errorf("SearchAll people scan: %w", err)
			}
			if p.AvatarFileID != nil {
				url := fmt.Sprintf("/api/v1/files/%s", p.AvatarFileID.String())
				p.AvatarURL = &url
			}
			p.Interests = splitInterests(rawInterests)
			p.MatchReason = "Search match"
			results.People = append(results.People, p)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("SearchAll people rows: %w", err)
		}
		rows.Close()
	}

	if searchGroups {
		rows, err := s.db.QueryContext(ctx, `
			SELECT
				c.id, c.title, COALESCE(c.description, ''), c.avatar_file_id,
				(SELECT COUNT(*) FROM conversation_participants cp WHERE cp.conversation_id = c.id) AS member_count,
				COALESCE(c.member_limit, 200), c.is_public, c.created_at,
				EXISTS (SELECT 1 FROM conversation_participants cp WHERE cp.conversation_id = c.id AND cp.user_id = $1) AS is_member
			FROM conversations c
			WHERE c.is_group = TRUE
			  AND c.is_public = TRUE
			  AND (
				  $2 = '' OR
				  LOWER(c.title) LIKE $3 ESCAPE '\' OR
				  LOWER(c.description) LIKE $3 ESCAPE '\'
			  )
			ORDER BY member_count DESC, c.created_at DESC
			LIMIT $4 OFFSET $5
		`, callerID, trimmed, likePattern, limit, offset)
		if err != nil {
			return nil, fmt.Errorf("SearchAll groups query: %w", err)
		}
		for rows.Next() {
			var g DiscoverGroup
			if err := rows.Scan(
				&g.ID, &g.Title, &g.Description, &g.AvatarFileID,
				&g.MemberCount, &g.MemberLimit, &g.IsPublic, &g.CreatedAt, &g.IsMember,
			); err != nil {
				rows.Close()
				return nil, fmt.Errorf("SearchAll groups scan: %w", err)
			}
			if g.AvatarFileID != nil {
				url := fmt.Sprintf("/api/v1/files/%s", g.AvatarFileID.String())
				g.AvatarURL = &url
			}
			results.Groups = append(results.Groups, g)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("SearchAll groups rows: %w", err)
		}
		rows.Close()
	}

	return results, nil
}

// HideRecommendation marks a user as hidden from the calling user's discover feed.
func (s *Service) HideRecommendation(ctx context.Context, callerID, targetUserID uuid.UUID) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO hidden_recommendations (user_id, target_user_id)
		VALUES ($1, $2)
		ON CONFLICT (user_id, target_user_id) DO NOTHING
	`, callerID, targetUserID)
	if err != nil {
		return fmt.Errorf("HideRecommendation: %w", err)
	}
	return nil
}

// Report records a user or community safety report.
func (s *Service) Report(ctx context.Context, callerID uuid.UUID, targetUserID, convID *uuid.UUID, reason, details string) error {
	cleanReason := strings.TrimSpace(reason)
	if cleanReason == "" {
		return ErrInvalidReport
	}
	if targetUserID == nil && convID == nil {
		return errors.New("must report either a user or a conversation")
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO user_reports (reporter_id, reported_user_id, reported_conversation_id, reason, details)
		VALUES ($1, $2, $3, $4, $5)
	`, callerID, targetUserID, convID, cleanReason, strings.TrimSpace(details))
	if err != nil {
		return fmt.Errorf("Report: %w", err)
	}
	return nil
}

// GetPreferences returns user discoverability preferences and interest tags.
func (s *Service) GetPreferences(ctx context.Context, callerID uuid.UUID) (*Preferences, error) {
	var isDiscoverable bool
	var rawInterests string
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(is_discoverable, TRUE), COALESCE(interests, '')
		FROM users WHERE id = $1
	`, callerID).Scan(&isDiscoverable, &rawInterests)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("user not found")
		}
		return nil, fmt.Errorf("GetPreferences: %w", err)
	}
	return &Preferences{
		IsDiscoverable: isDiscoverable,
		Interests:      splitInterests(rawInterests),
	}, nil
}

// UpdatePreferences updates user discoverability and interest tags.
func (s *Service) UpdatePreferences(ctx context.Context, callerID uuid.UUID, isDiscoverable *bool, interests *[]string) (*Preferences, error) {
	var setClauses []string
	var args []any
	argIdx := 1

	if isDiscoverable != nil {
		setClauses = append(setClauses, fmt.Sprintf("is_discoverable = $%d", argIdx))
		args = append(args, *isDiscoverable)
		argIdx++
	}

	if interests != nil {
		setClauses = append(setClauses, fmt.Sprintf("interests = $%d", argIdx))
		args = append(args, joinInterests(*interests))
		argIdx++
	}

	if len(setClauses) > 0 {
		query := fmt.Sprintf("UPDATE users SET %s WHERE id = $%d", strings.Join(setClauses, ", "), argIdx)
		args = append(args, callerID)
		if _, err := s.db.ExecContext(ctx, query, args...); err != nil {
			return nil, fmt.Errorf("UpdatePreferences: %w", err)
		}
	}

	return s.GetPreferences(ctx, callerID)
}
