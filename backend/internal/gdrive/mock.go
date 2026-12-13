package gdrive

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/google/uuid"
)

// MockObject stores in-memory file or folder state.
type MockObject struct {
	ID          string
	Name        string
	MimeType    string
	Parents     []string
	Content     []byte
	MD5         string
	SHA256      string
	IsFolder    bool
	CreatedTime time.Time
}

// MockStorageProvider provides a thread-safe in-memory implementation of StorageProvider for tests and dev mode.
type MockStorageProvider struct {
	mu         sync.RWMutex
	configured bool
	objects    map[string]*MockObject // id -> object
	quotaLimit int64
	quotaUsage int64

	// Fault injection for reliability tests
	InjectErrorOnUpload   error
	InjectErrorOnDownload error
	InjectErrorOnCreate   error
	UploadAttemptCount    int
	FailAttemptsBeforeOK  int
}

// NewMockStorageProvider creates an initialized mock provider.
func NewMockStorageProvider(configured bool) *MockStorageProvider {
	return &MockStorageProvider{
		configured: configured,
		objects:    make(map[string]*MockObject),
		quotaLimit: 15 * 1024 * 1024 * 1024, // 15 GB
	}
}

func (m *MockStorageProvider) IsConfigured() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.configured
}

func (m *MockStorageProvider) SetConfigured(configured bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configured = configured
}

func (m *MockStorageProvider) Upload(ctx context.Context, folderID string, filename string, mimeType string, content io.Reader, size int64) (*FileMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.UploadAttemptCount++
	if m.FailAttemptsBeforeOK > 0 && m.UploadAttemptCount <= m.FailAttemptsBeforeOK {
		return nil, errors.New("gdrive: transient 500 internal error simulated")
	}

	if m.InjectErrorOnUpload != nil {
		return nil, m.InjectErrorOnUpload
	}
	if !m.configured {
		return nil, errors.New("gdrive: mock provider unconfigured")
	}

	data, err := io.ReadAll(content)
	if err != nil {
		return nil, err
	}

	if m.quotaUsage+int64(len(data)) > m.quotaLimit {
		return nil, errors.New("gdrive: storage quota exceeded")
	}

	id := "mock-file-" + uuid.New().String()
	m5 := md5.Sum(data)
	s256 := sha256.Sum256(data)
	calcMD5 := hex.EncodeToString(m5[:])
	calcSHA256 := hex.EncodeToString(s256[:])

	now := time.Now()
	obj := &MockObject{
		ID:          id,
		Name:        filename,
		MimeType:    mimeType,
		Parents:     []string{folderID},
		Content:     data,
		MD5:         calcMD5,
		SHA256:      calcSHA256,
		IsFolder:    false,
		CreatedTime: now,
	}

	m.objects[id] = obj
	m.quotaUsage += int64(len(data))

	return &FileMetadata{
		ID:          id,
		Name:        filename,
		MimeType:    mimeType,
		SizeBytes:   int64(len(data)),
		Checksum:    calcSHA256,
		CreatedTime: now,
		Parents:     []string{folderID},
	}, nil
}

func (m *MockStorageProvider) Download(ctx context.Context, fileID string, w io.Writer) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.InjectErrorOnDownload != nil {
		return m.InjectErrorOnDownload
	}
	if !m.configured {
		return errors.New("gdrive: mock provider unconfigured")
	}

	obj, ok := m.objects[fileID]
	if !ok || obj.IsFolder {
		return errors.New("gdrive: file not found")
	}

	_, err := io.Copy(w, bytes.NewReader(obj.Content))
	return err
}

func (m *MockStorageProvider) Delete(ctx context.Context, fileID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.configured || fileID == "" {
		return nil
	}

	if obj, ok := m.objects[fileID]; ok {
		if !obj.IsFolder {
			m.quotaUsage -= int64(len(obj.Content))
		}
		delete(m.objects, fileID)
	}
	return nil
}

func (m *MockStorageProvider) GetMetadata(ctx context.Context, fileID string) (*FileMetadata, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if !m.configured {
		return nil, errors.New("gdrive: mock provider unconfigured")
	}

	obj, ok := m.objects[fileID]
	if !ok {
		return nil, errors.New("gdrive: file not found")
	}

	return &FileMetadata{
		ID:          obj.ID,
		Name:        obj.Name,
		MimeType:    obj.MimeType,
		SizeBytes:   int64(len(obj.Content)),
		Checksum:    obj.SHA256,
		CreatedTime: obj.CreatedTime,
		Parents:     obj.Parents,
	}, nil
}

func (m *MockStorageProvider) CreateFolder(ctx context.Context, parentFolderID string, folderName string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.InjectErrorOnCreate != nil {
		return "", m.InjectErrorOnCreate
	}
	if !m.configured {
		return "", errors.New("gdrive: mock provider unconfigured")
	}

	id := "mock-folder-" + uuid.New().String()
	m.objects[id] = &MockObject{
		ID:          id,
		Name:        folderName,
		MimeType:    folderMimeType,
		Parents:     []string{parentFolderID},
		IsFolder:    true,
		CreatedTime: time.Now(),
	}
	return id, nil
}

func (m *MockStorageProvider) FindFolder(ctx context.Context, parentFolderID string, folderName string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if !m.configured {
		return "", errors.New("gdrive: mock provider unconfigured")
	}

	for _, obj := range m.objects {
		if obj.IsFolder && obj.Name == folderName {
			if parentFolderID == "" {
				return obj.ID, nil
			}
			for _, p := range obj.Parents {
				if p == parentFolderID {
					return obj.ID, nil
				}
			}
		}
	}
	return "", nil
}

func (m *MockStorageProvider) Move(ctx context.Context, fileID string, currentFolderID string, targetFolderID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.configured {
		return errors.New("gdrive: mock provider unconfigured")
	}

	obj, ok := m.objects[fileID]
	if !ok {
		return errors.New("gdrive: file not found")
	}

	newParents := make([]string, 0, len(obj.Parents))
	for _, p := range obj.Parents {
		if p != currentFolderID {
			newParents = append(newParents, p)
		}
	}
	newParents = append(newParents, targetFolderID)
	obj.Parents = newParents
	return nil
}

func (m *MockStorageProvider) HealthCheck(ctx context.Context) (*HealthStatus, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if !m.configured {
		return &HealthStatus{Status: "unconfigured"}, nil
	}

	return &HealthStatus{
		Status:       "healthy",
		Email:        "mock-service-account@veza.local",
		StorageQuota: m.quotaLimit,
		StorageUsage: m.quotaUsage,
	}, nil
}
