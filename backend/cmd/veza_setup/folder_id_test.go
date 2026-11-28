package main

import (
	"testing"
)

func TestExtractFolderID_ValidCases(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "Raw Folder ID",
			input:    "1ExampleVezaRootFolderId0000001",
			expected: "1ExampleVezaRootFolderId0000001",
		},
		{
			name:     "Raw Folder ID with surrounding whitespace",
			input:    "   1ExampleVezaRootFolderId0000001 \n\t",
			expected: "1ExampleVezaRootFolderId0000001",
		},
		{
			name:     "Standard Google Drive URL",
			input:    "https://drive.google.com/drive/folders/1ExampleVezaRootFolderId0000001",
			expected: "1ExampleVezaRootFolderId0000001",
		},
		{
			name:     "URL with trailing slash",
			input:    "https://drive.google.com/drive/folders/1ExampleVezaRootFolderId0000001/",
			expected: "1ExampleVezaRootFolderId0000001",
		},
		{
			name:     "URL with query parameters",
			input:    "https://drive.google.com/drive/folders/1ExampleVezaRootFolderId0000001?usp=sharing&resourcekey=0-abc",
			expected: "1ExampleVezaRootFolderId0000001",
		},
		{
			name:     "Multi-login user URL (/u/0/)",
			input:    "https://drive.google.com/drive/u/0/folders/1ExampleVezaRootFolderId0000001",
			expected: "1ExampleVezaRootFolderId0000001",
		},
		{
			name:     "Multi-login user URL with query (/u/2/)",
			input:    "https://drive.google.com/drive/u/2/folders/1ExampleVezaRootFolderId0000001?usp=drive_link",
			expected: "1ExampleVezaRootFolderId0000001",
		},
		{
			name:     "Open with ID query parameter",
			input:    "https://drive.google.com/open?id=1ExampleVezaRootFolderId0000001",
			expected: "1ExampleVezaRootFolderId0000001",
		},
		{
			name:     "File /d/ URL",
			input:    "https://drive.google.com/file/d/1ExampleVezaRootFolderId0000001/view?usp=drivesdk",
			expected: "1ExampleVezaRootFolderId0000001",
		},
		{
			name:     "URL without protocol prefix",
			input:    "drive.google.com/drive/folders/1ExampleVezaRootFolderId0000001",
			expected: "1ExampleVezaRootFolderId0000001",
		},
		{
			name:     "Folder ID with hyphen and underscore",
			input:    "1a_b-C9fCjbtirptzSjPVHKZ94pa09mf7",
			expected: "1a_b-C9fCjbtirptzSjPVHKZ94pa09mf7",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ExtractFolderID(tt.input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, got)
			}
		})
	}
}

func TestExtractFolderID_InvalidCases(t *testing.T) {
	invalidInputs := []struct {
		name  string
		input string
	}{
		{"Empty string", ""},
		{"Whitespace only", "   \t\n  "},
		{"Too short", "12345"},
		{"Contains invalid characters", "1QbzQy9fCjbtirptzSjPVHKZ94pa!@#$%"},
		{"Non-Google URL without ID", "https://example.com/some/path"},
		{"Malformed folder URL", "https://drive.google.com/drive/folders/"},
	}

	for _, tt := range invalidInputs {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ExtractFolderID(tt.input)
			if err == nil {
				t.Errorf("expected error for input %q, got nil", tt.input)
			}
		})
	}
}
