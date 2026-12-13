package files

import (
	"errors"
	"testing"
)

func TestMimeAuditValidation(t *testing.T) {
	tests := []struct {
		name        string
		origName    string
		content     []byte
		claimedMime string
		wantMime    string
		wantErr     bool
		errIs       error
	}{
		{
			name:        "HTML payload claimed as image/png",
			origName:    "photo.png",
			content:     []byte("<!DOCTYPE html><html><body><script>alert(1)</script></body></html>"),
			claimedMime: "image/png",
			wantErr:     true,
			errIs:       ErrInvalidFileType,
		},
		{
			name:        "SVG payload with script claimed as image/png",
			origName:    "vector.png",
			content:     []byte("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"),
			claimedMime: "image/png",
			wantErr:     true,
			errIs:       ErrInvalidFileType,
		},
		{
			name:        "XML payload claimed as image/jpeg",
			origName:    "image.jpg",
			content:     []byte("<?xml version='1.0'?><root><payload>bad</payload></root>"),
			claimedMime: "image/jpeg",
			wantErr:     true,
			errIs:       ErrInvalidFileType,
		},
		{
			name:        "ZIP archive claiming image/jpeg",
			origName:    "archive.jpg",
			content:     append([]byte("PK\x03\x04"), make([]byte, 20)...),
			claimedMime: "image/jpeg",
			wantErr:     true,
			errIs:       ErrInvalidFileType,
		},
		{
			name:        "PDF claiming image/png",
			origName:    "doc.png",
			content:     append([]byte("%PDF-1.7"), make([]byte, 20)...),
			claimedMime: "image/png",
			wantErr:     true,
			errIs:       ErrInvalidFileType,
		},
		{
			name:        "Truncated PNG (< 8 bytes) claiming image/png",
			origName:    "tiny.png",
			content:     []byte{0x89, 0x50, 0x4E},
			claimedMime: "image/png",
			wantErr:     true,
			errIs:       ErrInvalidFileType,
		},
		{
			name:        "Truncated JPEG (< 3 bytes) claiming image/jpeg",
			origName:    "tiny.jpg",
			content:     []byte{0xFF, 0xD8},
			claimedMime: "image/jpeg",
			wantErr:     true,
			errIs:       ErrInvalidFileType,
		},
		{
			name:        "Valid PNG signature and claim",
			origName:    "valid.png",
			content:     append([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, make([]byte, 16)...),
			claimedMime: "image/png",
			wantMime:    "image/png",
			wantErr:     false,
		},
		{
			name:        "Valid JPEG signature and claim",
			origName:    "valid.jpg",
			content:     append([]byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01}, make([]byte, 16)...),
			claimedMime: "image/jpeg",
			wantMime:    "image/jpeg",
			wantErr:     false,
		},
		{
			name:        "Valid PDF signature and claim",
			origName:    "valid.pdf",
			content:     append([]byte("%PDF-1.4\n%...\nsome pdf content"), make([]byte, 16)...),
			claimedMime: "application/pdf",
			wantMime:    "application/pdf",
			wantErr:     false,
		},
		{
			name:        "Valid ZIP signature and claim",
			origName:    "valid.zip",
			content:     append([]byte("PK\x03\x04\x14\x00\x00\x00\x08\x00"), make([]byte, 20)...),
			claimedMime: "application/zip",
			wantMime:    "application/zip",
			wantErr:     false,
		},
		{
			// Polyglot demonstration: magic-byte validator accepts valid JPEG header
			// even if followed by HTML strings, proving validator is signature-based
			// and NOT full structural image parsing.
			name:        "Polyglot: JPEG magic header with embedded HTML payload (magic-byte limit)",
			origName:    "polyglot.jpg",
			content:     append([]byte{0xFF, 0xD8, 0xFF}, []byte("<script>alert('polyglot')</script>")...),
			claimedMime: "image/jpeg",
			wantMime:    "image/jpeg",
			wantErr:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := detectAndValidateMime(tc.origName, tc.content, tc.claimedMime)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (mime=%q)", got)
				}
				if tc.errIs != nil && !errors.Is(err, tc.errIs) {
					t.Fatalf("expected error %v, got %v", tc.errIs, err)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got != tc.wantMime {
					t.Fatalf("expected MIME %q, got %q", tc.wantMime, got)
				}
			}
		})
	}
}
