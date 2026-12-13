package main

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	// idPattern matches standard Google Drive object IDs (letters, digits, dashes, underscores).
	idPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{19,64}$`)

	ErrEmptyFolderID   = errors.New("folder ID cannot be empty")
	ErrInvalidFolderID = errors.New("invalid Google Drive folder ID format")
)

// ExtractFolderID automatically parses a raw folder ID or extracts it from any valid Google Drive URL.
func ExtractFolderID(input string) (string, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return "", ErrEmptyFolderID
	}

	// 1. If it doesn't look like a URL, test if it's already a raw valid ID
	if !strings.Contains(trimmed, "://") && !strings.Contains(trimmed, "/") && !strings.Contains(trimmed, "?") {
		if idPattern.MatchString(trimmed) {
			return trimmed, nil
		}
		return "", fmt.Errorf("%w: '%s' contains invalid characters or has unexpected length (must be 19-64 alphanumeric characters)", ErrInvalidFolderID, trimmed)
	}

	// 2. Normalize and parse URL
	rawURL := trimmed
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		rawURL = "https://" + rawURL
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("failed to parse URL: %w", err)
	}

	// 2a. Check query parameters first (e.g. drive.google.com/open?id=123...)
	if queryID := u.Query().Get("id"); queryID != "" {
		if idPattern.MatchString(queryID) {
			return queryID, nil
		}
	}

	// 2b. Check URL path segments
	// e.g. /drive/folders/1ExampleVezaRootFolderId0000001
	//      /drive/u/0/folders/1ExampleVezaRootFolderId0000001
	//      /file/d/1ExampleVezaRootFolderId0000001
	path := strings.Trim(u.Path, "/")
	segments := strings.Split(path, "/")

	for i, seg := range segments {
		if seg == "folders" || seg == "d" {
			if i+1 < len(segments) {
				candidate := segments[i+1]
				// Strip any trailing query or anchor if present in segment
				candidate = strings.Split(candidate, "?")[0]
				candidate = strings.Split(candidate, "#")[0]
				if idPattern.MatchString(candidate) {
					return candidate, nil
				}
			}
		}
	}

	// 2c. Fallback: check if the last segment itself is a valid ID
	if len(segments) > 0 {
		lastSeg := segments[len(segments)-1]
		if idPattern.MatchString(lastSeg) {
			return lastSeg, nil
		}
	}

	return "", fmt.Errorf("%w: could not find a valid Google Drive folder ID in '%s'", ErrInvalidFolderID, input)
}
