package discover

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/db"
)

func TestSplitAndJoinInterests(t *testing.T) {
	raw := "Technology, Cryptography; Privacy,  Security , Open Source"
	expected := []string{"Technology", "Cryptography", "Privacy", "Security", "Open Source"}

	parsed := splitInterests(raw)
	if !reflect.DeepEqual(parsed, expected) {
		t.Fatalf("splitInterests mismatch: got %v, expected %v", parsed, expected)
	}

	joined := joinInterests(parsed)
	expectedJoined := "Technology, Cryptography, Privacy, Security, Open Source"
	if joined != expectedJoined {
		t.Fatalf("joinInterests mismatch: got %q, expected %q", joined, expectedJoined)
	}

	// Test deduplication and case insensitivity
	withDups := []string{"Go", "Rust", "go", "RUST", "Python"}
	dedupJoined := joinInterests(withDups)
	expectedDedup := "Go, Rust, Python"
	if dedupJoined != expectedDedup {
		t.Fatalf("joinInterests dedup failed: got %q, expected %q", dedupJoined, expectedDedup)
	}

	// Empty cases
	if len(splitInterests("")) != 0 {
		t.Fatalf("expected empty slice for empty string")
	}
	if len(splitInterests("   ; ,  ")) != 0 {
		t.Fatalf("expected empty slice for whitespace string")
	}
	if joinInterests([]string{}) != "" {
		t.Fatalf("expected empty string for empty slice")
	}
}

func TestDiscoverStructSerialization(t *testing.T) {
	personID := "11111111-1111-1111-1111-111111111111"
	groupID := "22222222-2222-2222-2222-222222222222"

	person := DiscoverPerson{
		Username:          "alice",
		DisplayName:       "Alice Smith",
		Tagline:           "Cryptography enthusiast",
		IsVerified:        true,
		Interests:         []string{"Go", "Security"},
		MutualGroupsCount: 3,
		MatchReason:       "3 mutual groups • Shared interests: Security",
	}
	_ = personID
	_ = groupID

	group := DiscoverGroup{
		Title:       "Veza Developers",
		Description: "Open developer discussions",
		MemberCount: 42,
		MemberLimit: 500,
		IsPublic:    true,
		IsMember:    false,
	}

	searchRes := SearchResults{
		People: []DiscoverPerson{person},
		Groups: []DiscoverGroup{group},
	}

	if len(searchRes.People) != 1 || searchRes.People[0].Username != "alice" {
		t.Fatalf("expected person alice in search results")
	}
	if len(searchRes.Groups) != 1 || searchRes.Groups[0].Title != "Veza Developers" {
		t.Fatalf("expected group Veza Developers in search results")
	}
}

func TestDiscoverPostgres_ActiveVerifiedUsersAndLikeEscaping(t *testing.T) {
	pgURL := os.Getenv("DATABASE_URL")
	if pgURL == "" {
		t.Skip("DATABASE_URL not configured")
	}
	database, err := db.Connect(pgURL)
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer database.Close()

	ctx := context.Background()
	if _, err := database.RunMigrationsLocked(ctx, "../../migrations", true); err != nil {
		t.Fatalf("RunMigrationsLocked failed: %v", err)
	}

	svc := NewService(database)
	nano := time.Now().UnixNano()
	insertUser := func(tag string, verified, discoverable bool, status string) uuid.UUID {
		uid := uuid.New()
		uname := fmt.Sprintf("disc_%s_%d", tag, nano)
		_, err := database.ExecContext(ctx, `
			INSERT INTO users (id, username, email, password_hash, display_name, tagline, interests, is_verified, is_discoverable, account_status)
			VALUES ($1, $2, $3, 'hash', $4, $5, 'Cryptography', $6, $7, $8)
		`, uid, uname, uname+"@veza.test", "Display "+tag, "Tag "+tag, verified, discoverable, status)
		if err != nil {
			t.Fatalf("insert user %s: %v", tag, err)
		}
		return uid
	}

	callerID := insertUser("caller", true, true, "active")
	verifiedActiveID := insertUser("verified_pct_lit", true, true, "active")
	if _, err := database.ExecContext(ctx, `UPDATE users SET tagline = '100% literal _score' WHERE id = $1`, verifiedActiveID); err != nil {
		t.Fatalf("update tagline: %v", err)
	}
	unverifiedID := insertUser("unverified", false, true, "active")
	deletedID := insertUser("deleted", true, true, "deletion_requested")
	ordinaryID := insertUser("ordinary", true, true, "active")

	people, err := svc.GetDiscoverPeople(ctx, callerID, 50, 0)
	if err != nil {
		t.Fatalf("GetDiscoverPeople: %v", err)
	}
	seen := map[uuid.UUID]bool{}
	for _, p := range people {
		seen[p.ID] = true
	}
	if !seen[verifiedActiveID] || !seen[ordinaryID] {
		t.Fatalf("expected active verified users in discover feed, got %+v", seen)
	}
	if seen[unverifiedID] || seen[deletedID] {
		t.Fatalf("unverified or non-active user leaked into discover feed: %+v", seen)
	}

	// Wildcard '%' must match literal '%', NOT arbitrary ordinary users.
	pctResults, err := svc.SearchAll(ctx, callerID, "%", "people", 50, 0)
	if err != nil {
		t.Fatalf("SearchAll('%%'): %v", err)
	}
	for _, p := range pctResults.People {
		if p.ID == ordinaryID || p.ID == unverifiedID || p.ID == deletedID {
			t.Fatalf("LIKE wildcard unescaped or inactive user returned for '%%': %+v", p)
		}
	}
	foundLiteralPct := false
	for _, p := range pctResults.People {
		if p.ID == verifiedActiveID {
			foundLiteralPct = true
		}
	}
	if !foundLiteralPct {
		t.Fatalf("expected user with literal '100%%' tagline to match escaped '%%' search")
	}
}
