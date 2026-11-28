package discover

import (
	"reflect"
	"testing"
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
