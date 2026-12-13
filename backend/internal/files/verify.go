package files

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ErrChecksumMismatch indicates that downloaded storage bytes failed size or SHA-256 verification.
var ErrChecksumMismatch = errors.New("downloaded file failed integrity verification")

const maxVerifiedDownloadBytes int64 = 100 * 1024 * 1024

// VerifiedContent wraps an integrity-verified downloaded file backed by a private temporary file.
// Callers MUST call Close() when finished to close and remove the temporary file.
type VerifiedContent struct {
	file   *os.File
	path   string
	size   int64
	closed bool
}

// Read implements io.Reader over the verified temporary file.
func (v *VerifiedContent) Read(p []byte) (int, error) {
	if v == nil || v.file == nil {
		return 0, io.EOF
	}
	return v.file.Read(p)
}

// Size returns the verified byte length of the downloaded content.
func (v *VerifiedContent) Size() int64 {
	if v == nil {
		return 0
	}
	return v.size
}

// Close closes the underlying file handle and deletes the temporary file.
func (v *VerifiedContent) Close() error {
	if v == nil || v.closed {
		return nil
	}
	v.closed = true
	var firstErr error
	if v.file != nil {
		if err := v.file.Close(); err != nil {
			firstErr = err
		}
	}
	if v.path != "" {
		if err := os.Remove(v.path); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

type limitedDownloadWriter struct {
	w       io.Writer
	limit   int64
	written int64
}

func (l *limitedDownloadWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.limit-l.written {
		return 0, fmt.Errorf("%w: download exceeded maximum expected size (%d bytes)", ErrChecksumMismatch, l.limit)
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}

// PrepareVerifiedContent downloads a file from storage into a private temporary file,
// verifying expected size and SHA-256 checksum BEFORE callers commit HTTP 200 OK headers.
func (s *Service) PrepareVerifiedContent(ctx context.Context, rec *FileRecord) (*VerifiedContent, error) {
	if rec == nil || rec.DriveFileID == "" {
		return nil, ErrFileNotFound
	}
	if s.provider == nil || !s.provider.IsConfigured() {
		return nil, ErrStorageDisabled
	}

	checksumHex := strings.TrimSpace(rec.Checksum)
	if checksumHex == "" {
		return nil, fmt.Errorf("%w: missing stored checksum metadata", ErrChecksumMismatch)
	}
	expectedSum, err := hex.DecodeString(checksumHex)
	if err != nil || len(expectedSum) != sha256.Size {
		return nil, fmt.Errorf("%w: malformed stored checksum metadata", ErrChecksumMismatch)
	}

	if rec.SizeBytes < 0 {
		return nil, fmt.Errorf("%w: negative stored file size", ErrChecksumMismatch)
	}
	maxLimit := maxVerifiedDownloadBytes
	if s.maxFileSize > maxLimit {
		maxLimit = s.maxFileSize
	}
	if rec.SizeBytes > maxLimit {
		return nil, fmt.Errorf("%w: stored file size %d exceeds verification limit %d", ErrChecksumMismatch, rec.SizeBytes, maxLimit)
	}

	// Zero-byte files MUST NOT spill arbitrary upstream payloads to disk; verify empty stream strictly in-memory.
	if rec.SizeBytes == 0 {
		lw := &limitedDownloadWriter{w: io.Discard, limit: 0}
		hasher := sha256.New()
		if err := s.provider.Download(ctx, rec.DriveFileID, io.MultiWriter(lw, hasher)); err != nil {
			return nil, err
		}
		if lw.written != 0 {
			return nil, fmt.Errorf("%w: size mismatch (expected 0 bytes, got %d bytes)", ErrChecksumMismatch, lw.written)
		}
		if subtle.ConstantTimeCompare(hasher.Sum(nil), expectedSum) != 1 {
			return nil, fmt.Errorf("%w: sha256 digest mismatch", ErrChecksumMismatch)
		}
		return &VerifiedContent{
			file: nil,
			path: "",
			size: 0,
		}, nil
	}

	limit := rec.SizeBytes

	tmp, err := os.CreateTemp("", "veza-dl-*")
	if err != nil {
		return nil, fmt.Errorf("files.PrepareVerifiedContent: temp file: %w", err)
	}
	cleanupTemp := func() {
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
	}

	lw := &limitedDownloadWriter{w: tmp, limit: limit}
	hasher := sha256.New()
	if err := s.provider.Download(ctx, rec.DriveFileID, io.MultiWriter(lw, hasher)); err != nil {
		cleanupTemp()
		return nil, err
	}

	if lw.written != rec.SizeBytes {
		cleanupTemp()
		return nil, fmt.Errorf("%w: size mismatch (expected %d bytes, got %d bytes)", ErrChecksumMismatch, rec.SizeBytes, lw.written)
	}

	actualSum := hasher.Sum(nil)
	if subtle.ConstantTimeCompare(actualSum, expectedSum) != 1 {
		cleanupTemp()
		return nil, fmt.Errorf("%w: sha256 digest mismatch", ErrChecksumMismatch)
	}

	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		cleanupTemp()
		return nil, fmt.Errorf("files.PrepareVerifiedContent: rewind: %w", err)
	}

	return &VerifiedContent{
		file: tmp,
		path: tmp.Name(),
		size: lw.written,
	}, nil
}
