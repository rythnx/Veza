package gdrive

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/db"
)

// FolderManager coordinates Google Drive folder hierarchies and stores persistent references in PostgreSQL.
type FolderManager struct {
	db             *db.DB
	provider       StorageProvider
	rootFolderName string
	rootFolderID   string

	mu        sync.RWMutex
	userLocks sync.Map // map[uuid.UUID]*sync.Mutex
}

// NewFolderManager creates a folder manager instance.
func NewFolderManager(database *db.DB, provider StorageProvider, rootFolderName, rootFolderID string) *FolderManager {
	if rootFolderName == "" {
		rootFolderName = "Veza-Cloud"
	}
	return &FolderManager{
		db:             database,
		provider:       provider,
		rootFolderName: rootFolderName,
		rootFolderID:   rootFolderID,
	}
}

func (m *FolderManager) getUserLock(userID uuid.UUID) *sync.Mutex {
	val, _ := m.userLocks.LoadOrStore(userID, &sync.Mutex{})
	return val.(*sync.Mutex)
}

// EnsureRootAndSystemFolders ensures that Veza-Cloud/, users/, and system/ exist and are recorded in PostgreSQL.
func (m *FolderManager) EnsureRootAndSystemFolders(ctx context.Context) (rootID, usersID, systemID string, err error) {
	if !m.provider.IsConfigured() {
		return "", "", "", errors.New("gdrive: provider is not configured")
	}

	// 1. Try reading from database cache first
	rootID, _ = m.getSystemFolder(ctx, "root")
	usersID, _ = m.getSystemFolder(ctx, "users")
	systemID, _ = m.getSystemFolder(ctx, "system")

	if m.rootFolderID != "" && rootID != m.rootFolderID {
		rootID = ""
		usersID = ""
		systemID = ""
	}

	if rootID != "" && usersID != "" && systemID != "" {
		return rootID, usersID, systemID, nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Recheck under write lock
	rootID, _ = m.getSystemFolder(ctx, "root")
	usersID, _ = m.getSystemFolder(ctx, "users")
	systemID, _ = m.getSystemFolder(ctx, "system")

	if m.rootFolderID != "" && rootID != m.rootFolderID {
		rootID = ""
		usersID = ""
		systemID = ""
	}

	if rootID != "" && usersID != "" && systemID != "" {
		return rootID, usersID, systemID, nil
	}

	// 2. Resolve Root Folder
	if rootID == "" {
		if m.rootFolderID != "" {
			rootID = m.rootFolderID
		} else {
			// Find or create root folder
			foundID, err := m.provider.FindFolder(ctx, "", m.rootFolderName)
			if err != nil {
				return "", "", "", fmt.Errorf("find root folder: %w", err)
			}
			if foundID != "" {
				rootID = foundID
			} else {
				createdID, err := m.provider.CreateFolder(ctx, "", m.rootFolderName)
				if err != nil {
					return "", "", "", fmt.Errorf("create root folder: %w", err)
				}
				rootID = createdID
			}
		}
		if err := m.saveSystemFolder(ctx, "root", rootID); err != nil {
			return "", "", "", err
		}
	}

	// 3. Resolve users/ subfolder
	if usersID == "" {
		foundID, err := m.provider.FindFolder(ctx, rootID, "users")
		if err != nil {
			return "", "", "", fmt.Errorf("find users folder: %w", err)
		}
		if foundID != "" {
			usersID = foundID
		} else {
			createdID, err := m.provider.CreateFolder(ctx, rootID, "users")
			if err != nil {
				return "", "", "", fmt.Errorf("create users folder: %w", err)
			}
			usersID = createdID
		}
		if err := m.saveSystemFolder(ctx, "users", usersID); err != nil {
			return "", "", "", err
		}
	}

	// 4. Resolve system/ subfolder
	if systemID == "" {
		foundID, err := m.provider.FindFolder(ctx, rootID, "system")
		if err != nil {
			return "", "", "", fmt.Errorf("find system folder: %w", err)
		}
		if foundID != "" {
			systemID = foundID
		} else {
			createdID, err := m.provider.CreateFolder(ctx, rootID, "system")
			if err != nil {
				return "", "", "", fmt.Errorf("create system folder: %w", err)
			}
			systemID = createdID
		}
		if err := m.saveSystemFolder(ctx, "system", systemID); err != nil {
			return "", "", "", err
		}
	}

	return rootID, usersID, systemID, nil
}

// GetOrCreateUserFolders ensures a user has their isolated Google Drive folder and category subfolders.
func (m *FolderManager) GetOrCreateUserFolders(ctx context.Context, userID uuid.UUID) (*UserFolders, error) {
	if m.db == nil {
		return nil, errors.New("database not configured")
	}

	// 1. Check if user storage mapping already exists in PostgreSQL
	var (
		storageID            string
		userRootID           sql.NullString
		profileFolderID      sql.NullString
		attachmentsFolderID  sql.NullString
		generatedFolderID    sql.NullString
		chatArchivesFolderID sql.NullString
		userDataFolderID     sql.NullString
	)

	err := m.db.QueryRowContext(ctx, `
		SELECT storage_id, root_folder_id, profile_folder_id, attachments_folder_id,
		       generated_folder_id, chat_archives_folder_id, user_data_folder_id
		FROM user_storage_mappings
		WHERE user_id = $1
	`, userID).Scan(
		&storageID, &userRootID, &profileFolderID, &attachmentsFolderID,
		&generatedFolderID, &chatArchivesFolderID, &userDataFolderID,
	)

	if err == nil && userRootID.Valid && profileFolderID.Valid && attachmentsFolderID.Valid &&
		generatedFolderID.Valid && chatArchivesFolderID.Valid && userDataFolderID.Valid &&
		userRootID.String != "" && profileFolderID.String != "" && attachmentsFolderID.String != "" &&
		generatedFolderID.String != "" && chatArchivesFolderID.String != "" && userDataFolderID.String != "" {
		return &UserFolders{
			UserID:       userID,
			StorageID:    storageID,
			RootFolderID: userRootID.String,
			Profile:      profileFolderID.String,
			Attachments:  attachmentsFolderID.String,
			Generated:    generatedFolderID.String,
			ChatArchives: chatArchivesFolderID.String,
			UserData:     userDataFolderID.String,
		}, nil
	}

	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("query user storage mapping: %w", err)
	}

	// 2. Lock per-user mutex to avoid concurrent duplicate folder creation
	userLock := m.getUserLock(userID)
	userLock.Lock()
	defer userLock.Unlock()

	// Recheck under user lock
	err = m.db.QueryRowContext(ctx, `
		SELECT storage_id, root_folder_id, profile_folder_id, attachments_folder_id,
		       generated_folder_id, chat_archives_folder_id, user_data_folder_id
		FROM user_storage_mappings
		WHERE user_id = $1
	`, userID).Scan(
		&storageID, &userRootID, &profileFolderID, &attachmentsFolderID,
		&generatedFolderID, &chatArchivesFolderID, &userDataFolderID,
	)

	if err == nil && userRootID.Valid && profileFolderID.Valid && attachmentsFolderID.Valid &&
		generatedFolderID.Valid && chatArchivesFolderID.Valid && userDataFolderID.Valid &&
		userRootID.String != "" && profileFolderID.String != "" && attachmentsFolderID.String != "" &&
		generatedFolderID.String != "" && chatArchivesFolderID.String != "" && userDataFolderID.String != "" {
		return &UserFolders{
			UserID:       userID,
			StorageID:    storageID,
			RootFolderID: userRootID.String,
			Profile:      profileFolderID.String,
			Attachments:  attachmentsFolderID.String,
			Generated:    generatedFolderID.String,
			ChatArchives: chatArchivesFolderID.String,
			UserData:     userDataFolderID.String,
		}, nil
	}

	// 3. Ensure users/ root folder exists
	_, usersFolderID, _, err := m.EnsureRootAndSystemFolders(ctx)
	if err != nil {
		return nil, fmt.Errorf("ensure system folders: %w", err)
	}

	// 4. Generate stable, random storage ID if not already generated
	if storageID == "" {
		randBytes := make([]byte, 16)
		if _, err := rand.Read(randBytes); err != nil {
			return nil, fmt.Errorf("generate random storage id: %w", err)
		}
		storageID = hex.EncodeToString(randBytes)
	}

	// 5. Create or find user root folder under users/
	var userRootFolder string
	if userRootID.Valid && userRootID.String != "" {
		userRootFolder = userRootID.String
	} else {
		foundID, err := m.provider.FindFolder(ctx, usersFolderID, storageID)
		if err != nil {
			return nil, fmt.Errorf("find user folder: %w", err)
		}
		if foundID != "" {
			userRootFolder = foundID
		} else {
			createdID, err := m.provider.CreateFolder(ctx, usersFolderID, storageID)
			if err != nil {
				return nil, fmt.Errorf("create user folder: %w", err)
			}
			userRootFolder = createdID
		}
	}

	// 6. Create category subfolders under userRootFolder
	profileID, err := m.ensureSubfolder(ctx, userRootFolder, "profile", profileFolderID)
	if err != nil {
		return nil, err
	}

	attachmentsID, err := m.ensureSubfolder(ctx, userRootFolder, "attachments", attachmentsFolderID)
	if err != nil {
		return nil, err
	}

	generatedID, err := m.ensureSubfolder(ctx, userRootFolder, "generated", generatedFolderID)
	if err != nil {
		return nil, err
	}

	chatArchivesID, err := m.ensureSubfolder(ctx, userRootFolder, "chat-archives", chatArchivesFolderID)
	if err != nil {
		return nil, err
	}

	userDataID, err := m.ensureSubfolder(ctx, userRootFolder, "user-data", userDataFolderID)
	if err != nil {
		return nil, err
	}

	// 7. Persist to PostgreSQL
	_, err = m.db.ExecContext(ctx, `
		INSERT INTO user_storage_mappings (
			user_id, storage_id, root_folder_id, profile_folder_id,
			attachments_folder_id, generated_folder_id, chat_archives_folder_id, user_data_folder_id, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
		ON CONFLICT (user_id) DO UPDATE SET
			storage_id = EXCLUDED.storage_id,
			root_folder_id = EXCLUDED.root_folder_id,
			profile_folder_id = EXCLUDED.profile_folder_id,
			attachments_folder_id = EXCLUDED.attachments_folder_id,
			generated_folder_id = EXCLUDED.generated_folder_id,
			chat_archives_folder_id = EXCLUDED.chat_archives_folder_id,
			user_data_folder_id = EXCLUDED.user_data_folder_id,
			updated_at = now()
	`, userID, storageID, userRootFolder, profileID, attachmentsID, generatedID, chatArchivesID, userDataID)
	if err != nil {
		return nil, fmt.Errorf("persist user storage mapping: %w", err)
	}

	return &UserFolders{
		UserID:       userID,
		StorageID:    storageID,
		RootFolderID: userRootFolder,
		Profile:      profileID,
		Attachments:  attachmentsID,
		Generated:    generatedID,
		ChatArchives: chatArchivesID,
		UserData:     userDataID,
	}, nil
}

func (m *FolderManager) ensureSubfolder(ctx context.Context, parentID, name string, existing sql.NullString) (string, error) {
	if existing.Valid && existing.String != "" {
		return existing.String, nil
	}
	foundID, err := m.provider.FindFolder(ctx, parentID, name)
	if err != nil {
		return "", fmt.Errorf("find %s folder: %w", name, err)
	}
	if foundID != "" {
		return foundID, nil
	}
	createdID, err := m.provider.CreateFolder(ctx, parentID, name)
	if err != nil {
		return "", fmt.Errorf("create %s folder: %w", name, err)
	}
	return createdID, nil
}

// ResolveFolderForCategory returns the specific Google Drive folder ID for a user and storage category.
func (m *FolderManager) ResolveFolderForCategory(ctx context.Context, userID uuid.UUID, category StorageCategory) (string, error) {
	folders, err := m.GetOrCreateUserFolders(ctx, userID)
	if err != nil {
		return "", err
	}

	switch category {
	case CategoryProfile:
		return folders.Profile, nil
	case CategoryAttachments:
		return folders.Attachments, nil
	case CategoryGenerated:
		return folders.Generated, nil
	case CategoryChatArchives:
		return folders.ChatArchives, nil
	case CategoryUserData:
		return folders.UserData, nil
	default:
		return folders.Attachments, nil
	}
}

func (m *FolderManager) getSystemFolder(ctx context.Context, key string) (string, error) {
	if m.db == nil {
		return "", errors.New("database not configured")
	}
	var id string
	err := m.db.QueryRowContext(ctx, "SELECT drive_folder_id FROM storage_system_folders WHERE folder_key = $1", key).Scan(&id)
	if err != nil {
		return "", err
	}
	return id, nil
}

func (m *FolderManager) saveSystemFolder(ctx context.Context, key, id string) error {
	if m.db == nil {
		return errors.New("database not configured")
	}
	_, err := m.db.ExecContext(ctx, `
		INSERT INTO storage_system_folders (folder_key, drive_folder_id, created_at)
		VALUES ($1, $2, now())
		ON CONFLICT (folder_key) DO UPDATE SET drive_folder_id = EXCLUDED.drive_folder_id
	`, key, id)
	return err
}
