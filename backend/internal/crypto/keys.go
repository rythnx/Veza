// Package crypto implements server-side prekey bundle distribution for E2EE.
// The server stores and distributes public keys only; private keys never leave user devices.
package crypto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/db"
)

var (
	ErrBundleNotFound       = errors.New("prekey bundle not found for user")
	ErrInvalidPrekeys       = errors.New("identity_public_key, identity_signing_key, signed_prekey_public, and signed_prekey_sig are required")
	ErrInvalidKeyEncoding   = errors.New("one or more keys have invalid base64 encoding or incorrect byte length")
	ErrTooManyOneTimeKeys   = errors.New("one-time prekeys batch exceeds maximum allowed limit (50)")
	ErrIdentityMismatch     = errors.New("registered identity key does not match existing key for this account")
	ErrPrekeyAccessDenied   = errors.New("cannot access prekey bundle for user")
	ErrVaultVersionConflict = errors.New("vault version conflict")
)

const (
	MaxOneTimePrekeysBatch = 50
	MaxStoredOneTimeKeys   = 100
	KeyLen32               = 32
	SigLen64               = 64
)

// PrekeyBundle contains public keys needed by a sender to initiate an E2EE session.
type PrekeyBundle struct {
	UserID             uuid.UUID `json:"user_id"`
	IdentityPublicKey  string    `json:"identity_public_key"`
	IdentitySigningKey string    `json:"identity_signing_key,omitempty"`
	SignedPrekeyPublic string    `json:"signed_prekey_public"`
	SignedPrekeySig    string    `json:"signed_prekey_sig"`
	OneTimePrekey      *string   `json:"one_time_prekey,omitempty"` // consumed on fetch
}

// UploadPrekeysInput holds keys submitted by a device upon registration or key rotation.
type UploadPrekeysInput struct {
	Password           string   `json:"password,omitempty"` // required only for identity replacement
	IdentityPublicKey  string   `json:"identity_public_key"`
	IdentitySigningKey string   `json:"identity_signing_key"`
	SignedPrekeyPublic string   `json:"signed_prekey_public"`
	SignedPrekeySig    string   `json:"signed_prekey_sig"`
	OneTimePrekeys     []string `json:"one_time_prekeys"` // list of base64 public keys
}

// IdentityStatus reports whether an account already has an established public encryption identity.
type IdentityStatus struct {
	HasRegisteredIdentity   bool       `json:"has_registered_identity"`
	IdentityPublicKey       string     `json:"identity_public_key,omitempty"`
	IdentitySigningKey      string     `json:"identity_signing_key,omitempty"`
	OneTimePrekeysRemaining int        `json:"one_time_prekeys_remaining"`
	UpdatedAt               *time.Time `json:"updated_at,omitempty"`
}

var zeroKey32 [KeyLen32]byte

type wrappedSentinelError struct {
	sentinel error
	msg      string
}

func (e wrappedSentinelError) Error() string { return e.msg }
func (e wrappedSentinelError) Unwrap() error { return e.sentinel }

func isAllZeroKey(b []byte) bool {
	return len(b) == KeyLen32 && bytes.Equal(b, zeroKey32[:])
}

// Validate verifies that the required public keys are present, well-formed, of exact expected lengths,
// non-zero, and cryptographically authentic (signed_prekey_sig verified against identity_signing_key).
func (in *UploadPrekeysInput) Validate() error {
	if in.IdentityPublicKey == "" || in.IdentitySigningKey == "" || in.SignedPrekeyPublic == "" || in.SignedPrekeySig == "" {
		return ErrInvalidPrekeys
	}

	// Validate IdentityPublicKey (X25519, 32 bytes)
	idPubBytes, err := base64.StdEncoding.DecodeString(in.IdentityPublicKey)
	if err != nil || len(idPubBytes) != KeyLen32 || isAllZeroKey(idPubBytes) {
		return fmt.Errorf("%w: identity_public_key must be non-zero 32 bytes", ErrInvalidKeyEncoding)
	}

	// Validate IdentitySigningKey (Ed25519, 32 bytes)
	idSignBytes, err := base64.StdEncoding.DecodeString(in.IdentitySigningKey)
	if err != nil || len(idSignBytes) != KeyLen32 || isAllZeroKey(idSignBytes) {
		return fmt.Errorf("%w: identity_signing_key must be non-zero 32 bytes", ErrInvalidKeyEncoding)
	}

	// Validate SignedPrekeyPublic (X25519, 32 bytes)
	spkPubBytes, err := base64.StdEncoding.DecodeString(in.SignedPrekeyPublic)
	if err != nil || len(spkPubBytes) != KeyLen32 || isAllZeroKey(spkPubBytes) {
		return fmt.Errorf("%w: signed_prekey_public must be non-zero 32 bytes", ErrInvalidKeyEncoding)
	}

	// Validate SignedPrekeySig (Ed25519 signature, 64 bytes)
	sigBytes, err := base64.StdEncoding.DecodeString(in.SignedPrekeySig)
	if err != nil || len(sigBytes) != SigLen64 {
		return fmt.Errorf("%w: signed_prekey_sig must be 64 bytes", ErrInvalidKeyEncoding)
	}

	// Cryptographic verification: verify that signed_prekey_sig was created by identity_signing_key over signed_prekey_public
	if !ed25519.Verify(idSignBytes, spkPubBytes, sigBytes) {
		return fmt.Errorf("%w: signed_prekey_sig is invalid or forged for the provided identity_signing_key", ErrInvalidKeyEncoding)
	}

	if len(in.OneTimePrekeys) > MaxOneTimePrekeysBatch {
		return ErrTooManyOneTimeKeys
	}

	for i, otpk := range in.OneTimePrekeys {
		otpkBytes, err := base64.StdEncoding.DecodeString(otpk)
		if err != nil || len(otpkBytes) != KeyLen32 || isAllZeroKey(otpkBytes) {
			return fmt.Errorf("%w: one_time_prekeys[%d] must be non-zero 32 bytes", ErrInvalidKeyEncoding, i)
		}
	}

	return nil
}

// Service manages prekey bundles in PostgreSQL.
type Service struct {
	db *db.DB
}

// NewService creates a crypto.Service.
func NewService(database *db.DB) *Service {
	return &Service{db: database}
}

// UploadPrekeys registers or updates a user's prekey bundle and stores one-time prekeys.
func (s *Service) UploadPrekeys(ctx context.Context, userID uuid.UUID, in UploadPrekeysInput) error {
	if err := in.Validate(); err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("crypto.UploadPrekeys: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	// Check if user already has an identity key registered (locked to prevent initial upload race)
	var existingIdPub, existingIdSign sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT identity_public_key, identity_signing_key
		FROM user_keys WHERE user_id = $1
		FOR UPDATE
	`, userID).Scan(&existingIdPub, &existingIdSign)

	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("crypto.UploadPrekeys: query existing keys: %w", err)
	}

	// Prevent unauthorized identity key change if an identity was already established
	if err == nil && existingIdPub.Valid && existingIdPub.String != "" {
		if existingIdPub.String != in.IdentityPublicKey {
			return fmt.Errorf("%w: cannot overwrite existing identity key without password re-authentication", ErrIdentityMismatch)
		}
		if existingIdSign.Valid && existingIdSign.String != "" && in.IdentitySigningKey != "" {
			if existingIdSign.String != in.IdentitySigningKey {
				return fmt.Errorf("%w: cannot overwrite existing identity signing key without password re-authentication", ErrIdentityMismatch)
			}
		}
	}

	// Upsert user_keys
	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_keys (user_id, identity_public_key, identity_signing_key, signed_prekey_public, signed_prekey_sig, updated_at)
		VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (user_id) DO UPDATE SET
			identity_public_key = EXCLUDED.identity_public_key,
			identity_signing_key = EXCLUDED.identity_signing_key,
			signed_prekey_public = EXCLUDED.signed_prekey_public,
			signed_prekey_sig = EXCLUDED.signed_prekey_sig,
			updated_at = now()
	`, userID, in.IdentityPublicKey, in.IdentitySigningKey, in.SignedPrekeyPublic, in.SignedPrekeySig)
	if err != nil {
		return fmt.Errorf("crypto.UploadPrekeys: upsert user_keys: %w", err)
	}

	// Clean up old consumed one-time prekeys
	_, _ = tx.ExecContext(ctx, `
		DELETE FROM one_time_prekeys
		WHERE user_id = $1 AND consumed_at IS NOT NULL AND consumed_at < now() - INTERVAL '7 days'
	`, userID)

	// Check active unused OTPK count to prevent exhaustion / flooding
	var activeCount int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM one_time_prekeys WHERE user_id = $1 AND consumed_at IS NULL
	`, userID).Scan(&activeCount); err != nil {
		return fmt.Errorf("crypto.UploadPrekeys: count active prekeys: %w", err)
	}

	// Insert one-time prekeys with monotonic key IDs if below threshold
	if len(in.OneTimePrekeys) > 0 && activeCount < MaxStoredOneTimeKeys {
		var nextKeyID int
		if err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(MAX(key_id), -1) + 1 FROM one_time_prekeys WHERE user_id = $1
		`, userID).Scan(&nextKeyID); err != nil {
			return fmt.Errorf("crypto.UploadPrekeys: query next otpk id: %w", err)
		}
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO one_time_prekeys (user_id, key_id, public_key)
			VALUES ($1, $2, $3)
		`)
		if err != nil {
			return fmt.Errorf("crypto.UploadPrekeys: prepare otpk: %w", err)
		}
		defer stmt.Close()

		for idx, key := range in.OneTimePrekeys {
			if activeCount+idx >= MaxStoredOneTimeKeys {
				break
			}
			if _, err := stmt.ExecContext(ctx, userID, nextKeyID+idx, key); err != nil {
				return fmt.Errorf("crypto.UploadPrekeys: insert otpk[%d]: %w", idx, err)
			}
		}
	}

	return tx.Commit()
}

// ReplaceIdentity overwrites a user's prekey bundle after verified password re-authentication.
func (s *Service) ReplaceIdentity(ctx context.Context, userID uuid.UUID, in UploadPrekeysInput) error {
	if err := in.Validate(); err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("crypto.ReplaceIdentity: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	// Upsert user_keys with new identity
	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_keys (user_id, identity_public_key, identity_signing_key, signed_prekey_public, signed_prekey_sig, updated_at)
		VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (user_id) DO UPDATE SET
			identity_public_key = EXCLUDED.identity_public_key,
			identity_signing_key = EXCLUDED.identity_signing_key,
			signed_prekey_public = EXCLUDED.signed_prekey_public,
			signed_prekey_sig = EXCLUDED.signed_prekey_sig,
			updated_at = now()
	`, userID, in.IdentityPublicKey, in.IdentitySigningKey, in.SignedPrekeyPublic, in.SignedPrekeySig)
	if err != nil {
		return fmt.Errorf("crypto.ReplaceIdentity: upsert user_keys: %w", err)
	}

	// Invalidate existing OTPKs
	if _, err := tx.ExecContext(ctx, `DELETE FROM one_time_prekeys WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("crypto.ReplaceIdentity: delete old otpks: %w", err)
	}

	// Insert fresh OTPKs
	if len(in.OneTimePrekeys) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO one_time_prekeys (user_id, key_id, public_key)
			VALUES ($1, $2, $3)
		`)
		if err != nil {
			return fmt.Errorf("crypto.ReplaceIdentity: prepare otpk: %w", err)
		}
		defer stmt.Close()

		for idx, key := range in.OneTimePrekeys {
			if _, err := stmt.ExecContext(ctx, userID, idx, key); err != nil {
				return fmt.Errorf("crypto.ReplaceIdentity: insert otpk[%d]: %w", idx, err)
			}
		}
	}

	return tx.Commit()
}

// GetIdentityStatus checks if a user has an established identity.
func (s *Service) GetIdentityStatus(ctx context.Context, userID uuid.UUID) (*IdentityStatus, error) {
	var idPub, idSign string
	var updatedAt time.Time

	err := s.db.QueryRowContext(ctx, `
		SELECT identity_public_key, COALESCE(identity_signing_key, ''), updated_at
		FROM user_keys
		WHERE user_id = $1
	`, userID).Scan(&idPub, &idSign, &updatedAt)

	if errors.Is(err, sql.ErrNoRows) {
		return &IdentityStatus{HasRegisteredIdentity: false}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("crypto.GetIdentityStatus: %w", err)
	}

	var otpkCount int
	if err := s.db.QueryRowContext(ctx, `
		SELECT count(*) FROM one_time_prekeys WHERE user_id = $1 AND consumed_at IS NULL
	`, userID).Scan(&otpkCount); err != nil {
		return nil, fmt.Errorf("crypto.GetIdentityStatus: count otpks: %w", err)
	}

	return &IdentityStatus{
		HasRegisteredIdentity:   true,
		IdentityPublicKey:       idPub,
		IdentitySigningKey:      idSign,
		OneTimePrekeysRemaining: otpkCount,
		UpdatedAt:               &updatedAt,
	}, nil
}

// GetPrekeyBundle fetches a user's public prekey bundle and optionally consumes one unused one-time prekey.
func (s *Service) GetPrekeyBundle(ctx context.Context, targetUserID uuid.UUID, consume ...bool) (*PrekeyBundle, error) {
	return s.GetPrekeyBundleForCaller(ctx, uuid.Nil, targetUserID, consume...)
}

// GetPrekeyBundleForCaller fetches an active, verified user's public prekey bundle while enforcing
// block relationships when callerID is provided.
func (s *Service) GetPrekeyBundleForCaller(ctx context.Context, callerID, targetUserID uuid.UUID, consume ...bool) (*PrekeyBundle, error) {
	if callerID != uuid.Nil && callerID != targetUserID {
		var isBlocked bool
		if err := s.db.QueryRowContext(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM blocked_users
				WHERE (blocker_id = $1 AND blocked_id = $2)
				   OR (blocker_id = $2 AND blocked_id = $1)
			)
		`, callerID, targetUserID).Scan(&isBlocked); err != nil {
			return nil, fmt.Errorf("crypto.GetPrekeyBundle: check blocked: %w", err)
		}
		if isBlocked {
			return nil, ErrPrekeyAccessDenied
		}
	}

	shouldConsume := true
	if len(consume) > 0 {
		shouldConsume = consume[0]
	}

	// Fast non-transactional path for read-only peeks
	if !shouldConsume {
		var bundle PrekeyBundle
		bundle.UserID = targetUserID
		var idSign sql.NullString
		err := s.db.QueryRowContext(ctx, `
			SELECT uk.identity_public_key, uk.identity_signing_key, uk.signed_prekey_public, uk.signed_prekey_sig
			FROM user_keys uk
			JOIN users u ON u.id = uk.user_id
			WHERE uk.user_id = $1
			  AND u.is_verified = TRUE
			  AND COALESCE(u.account_status, 'active') = 'active'
		`, targetUserID).Scan(
			&bundle.IdentityPublicKey,
			&idSign,
			&bundle.SignedPrekeyPublic,
			&bundle.SignedPrekeySig,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrBundleNotFound
		}
		if err != nil {
			return nil, fmt.Errorf("crypto.GetPrekeyBundle: query user_keys: %w", err)
		}
		if idSign.Valid {
			bundle.IdentitySigningKey = idSign.String
		}
		return &bundle, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("crypto.GetPrekeyBundle: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var bundle PrekeyBundle
	bundle.UserID = targetUserID
	var idSign sql.NullString

	err = tx.QueryRowContext(ctx, `
		SELECT uk.identity_public_key, uk.identity_signing_key, uk.signed_prekey_public, uk.signed_prekey_sig
		FROM user_keys uk
		JOIN users u ON u.id = uk.user_id
		WHERE uk.user_id = $1
		  AND u.is_verified = TRUE
		  AND COALESCE(u.account_status, 'active') = 'active'
	`, targetUserID).Scan(
		&bundle.IdentityPublicKey,
		&idSign,
		&bundle.SignedPrekeyPublic,
		&bundle.SignedPrekeySig,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrBundleNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("crypto.GetPrekeyBundle: query user_keys: %w", err)
	}
	if idSign.Valid {
		bundle.IdentitySigningKey = idSign.String
	}

	if shouldConsume {
		// Atomically fetch and consume a single one-time prekey if available
		var otpkID uuid.UUID
		var otpkPub string
		err = tx.QueryRowContext(ctx, `
			SELECT id, public_key
			FROM one_time_prekeys
			WHERE user_id = $1 AND consumed_at IS NULL
			ORDER BY created_at ASC
			FOR UPDATE SKIP LOCKED
			LIMIT 1
		`, targetUserID).Scan(&otpkID, &otpkPub)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("crypto.GetPrekeyBundle: claim otpk: %w", err)
		}
		if err == nil {
			if _, updErr := tx.ExecContext(ctx, `UPDATE one_time_prekeys SET consumed_at = $1 WHERE id = $2`, time.Now(), otpkID); updErr != nil {
				return nil, fmt.Errorf("crypto.GetPrekeyBundle: mark otpk consumed: %w", updErr)
			}
			bundle.OneTimePrekey = &otpkPub
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("crypto.GetPrekeyBundle: commit: %w", err)
	}
	return &bundle, nil
}

// ClaimPrekeyBundle checks caller/target block status and atomically consumes one OTPK via explicit POST request.
func (s *Service) ClaimPrekeyBundle(ctx context.Context, callerID, targetUserID uuid.UUID) (*PrekeyBundle, error) {
	if callerID != uuid.Nil && callerID != targetUserID {
		var isBlocked bool
		if err := s.db.QueryRowContext(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM blocked_users
				WHERE (blocker_id = $1 AND blocked_id = $2)
				   OR (blocker_id = $2 AND blocked_id = $1)
			)
		`, callerID, targetUserID).Scan(&isBlocked); err != nil {
			return nil, fmt.Errorf("crypto.ClaimPrekeyBundle: check blocked: %w", err)
		}
		if isBlocked {
			return nil, ErrPrekeyAccessDenied
		}
	}
	return s.GetPrekeyBundle(ctx, targetUserID, true)
}

// KeyVault represents client-side encrypted key vault payload.
// Private keys are encrypted client-side using a key derived from user credentials;
// the server never possesses the plaintext keys or derivation passphrase.
type KeyVault struct {
	HasVault           bool      `json:"has_vault"`
	VaultCiphertext    string    `json:"vault_ciphertext,omitempty"`
	VaultNonce         string    `json:"vault_nonce,omitempty"`
	VaultSalt          string    `json:"vault_salt,omitempty"`
	VaultVersion       int       `json:"vault_version,omitempty"`
	PasswordWrappedVek string    `json:"password_wrapped_vek,omitempty"`
	PasswordWrapNonce  string    `json:"password_wrap_nonce,omitempty"`
	RecoveryWrappedVek string    `json:"recovery_wrapped_vek,omitempty"`
	RecoveryWrapNonce  string    `json:"recovery_wrap_nonce,omitempty"`
	RecoverySalt       string    `json:"recovery_salt,omitempty"`
	UpdatedAt          time.Time `json:"updated_at,omitempty"`
}

type SaveVaultInput struct {
	VaultCiphertext    string `json:"vault_ciphertext"`
	VaultNonce         string `json:"vault_nonce"`
	VaultSalt          string `json:"vault_salt,omitempty"`
	VaultVersion       int    `json:"vault_version"`
	PasswordWrappedVek string `json:"password_wrapped_vek,omitempty"`
	PasswordWrapNonce  string `json:"password_wrap_nonce,omitempty"`
	RecoveryWrappedVek string `json:"recovery_wrapped_vek,omitempty"`
	RecoveryWrapNonce  string `json:"recovery_wrap_nonce,omitempty"`
	RecoverySalt       string `json:"recovery_salt,omitempty"`
	ClearPasswordWrap  bool   `json:"clear_password_wrap,omitempty"`
	IdentityPublicKey  string `json:"identity_public_key,omitempty"`
	IdentitySigningKey string `json:"identity_signing_key,omitempty"`
	SignedPrekeyPublic string `json:"signed_prekey_public,omitempty"`
	SignedPrekeySig    string `json:"signed_prekey_sig,omitempty"`
}

func (s *Service) GetKeyVault(ctx context.Context, userID uuid.UUID) (*KeyVault, error) {
	var ct, nonce, salt, pwVek, pwNonce, recVek, recNonce, recSalt string
	var ver int
	var updated time.Time
	err := s.db.QueryRowContext(ctx, `
		SELECT vault_ciphertext, vault_nonce, COALESCE(vault_salt, ''), vault_version,
		       COALESCE(password_wrapped_vek, ''), COALESCE(password_wrap_nonce, ''),
		       COALESCE(recovery_wrapped_vek, ''), COALESCE(recovery_wrap_nonce, ''),
		       COALESCE(recovery_salt, ''), updated_at
		FROM user_key_vaults
		WHERE user_id = $1
	`, userID).Scan(&ct, &nonce, &salt, &ver, &pwVek, &pwNonce, &recVek, &recNonce, &recSalt, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return &KeyVault{HasVault: false}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("crypto.GetKeyVault: %w", err)
	}
	return &KeyVault{
		HasVault:           true,
		VaultCiphertext:    ct,
		VaultNonce:         nonce,
		VaultSalt:          salt,
		VaultVersion:       ver,
		PasswordWrappedVek: pwVek,
		PasswordWrapNonce:  pwNonce,
		RecoveryWrappedVek: recVek,
		RecoveryWrapNonce:  recNonce,
		RecoverySalt:       recSalt,
		UpdatedAt:          updated,
	}, nil
}

func (s *Service) SaveKeyVault(ctx context.Context, userID uuid.UUID, in SaveVaultInput) error {
	if in.VaultCiphertext == "" || in.VaultNonce == "" {
		return errors.New("vault_ciphertext and vault_nonce are required")
	}
	if in.VaultVersion <= 0 {
		in.VaultVersion = 1
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("crypto.SaveKeyVault: begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	// Version protection: atomically lock the row with FOR UPDATE and do not allow downgrading or race condition overwrite of newer vault version
	var existingVer int
	err = tx.QueryRowContext(ctx, `SELECT vault_version FROM user_key_vaults WHERE user_id = $1 FOR UPDATE`, userID).Scan(&existingVer)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("crypto.SaveKeyVault: check vault version: %w", err)
	}
	if err == nil && existingVer > in.VaultVersion {
		return wrappedSentinelError{
			sentinel: ErrVaultVersionConflict,
			msg:      fmt.Sprintf("cannot downgrade existing vault version %d to version %d", existingVer, in.VaultVersion),
		}
	}

	if in.ClearPasswordWrap {
		in.PasswordWrappedVek = ""
		in.PasswordWrapNonce = ""
	}

	res, err := tx.ExecContext(ctx, `
		INSERT INTO user_key_vaults (
			user_id, vault_ciphertext, vault_nonce, vault_salt, vault_version,
			password_wrapped_vek, password_wrap_nonce, recovery_wrapped_vek, recovery_wrap_nonce, recovery_salt,
			updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
		ON CONFLICT (user_id) DO UPDATE SET
			vault_ciphertext = EXCLUDED.vault_ciphertext,
			vault_nonce = EXCLUDED.vault_nonce,
			vault_salt = CASE WHEN EXCLUDED.vault_salt <> '' THEN EXCLUDED.vault_salt ELSE user_key_vaults.vault_salt END,
			vault_version = EXCLUDED.vault_version,
			password_wrapped_vek = CASE 
				WHEN $11 THEN '' 
				WHEN EXCLUDED.password_wrapped_vek <> '' THEN EXCLUDED.password_wrapped_vek 
				ELSE user_key_vaults.password_wrapped_vek 
			END,
			password_wrap_nonce = CASE 
				WHEN $11 THEN '' 
				WHEN EXCLUDED.password_wrap_nonce <> '' THEN EXCLUDED.password_wrap_nonce 
				ELSE user_key_vaults.password_wrap_nonce 
			END,
			recovery_wrapped_vek = CASE WHEN EXCLUDED.recovery_wrapped_vek <> '' THEN EXCLUDED.recovery_wrapped_vek ELSE user_key_vaults.recovery_wrapped_vek END,
			recovery_wrap_nonce = CASE WHEN EXCLUDED.recovery_wrap_nonce <> '' THEN EXCLUDED.recovery_wrap_nonce ELSE user_key_vaults.recovery_wrap_nonce END,
			recovery_salt = CASE WHEN EXCLUDED.recovery_salt <> '' THEN EXCLUDED.recovery_salt ELSE user_key_vaults.recovery_salt END,
			updated_at = now()
		WHERE user_key_vaults.vault_version <= EXCLUDED.vault_version
	`, userID, in.VaultCiphertext, in.VaultNonce, in.VaultSalt, in.VaultVersion,
		in.PasswordWrappedVek, in.PasswordWrapNonce, in.RecoveryWrappedVek, in.RecoveryWrapNonce, in.RecoverySalt, in.ClearPasswordWrap)
	if err != nil {
		return fmt.Errorf("crypto.SaveKeyVault: upsert vault: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return wrappedSentinelError{
			sentinel: ErrVaultVersionConflict,
			msg:      fmt.Sprintf("crypto.SaveKeyVault: version conflict: existing vault version is newer than %d", in.VaultVersion),
		}
	}

	// If the client also provided public keys, synchronize user_keys atomically
	if in.IdentityPublicKey != "" && in.IdentitySigningKey != "" && in.SignedPrekeyPublic != "" && in.SignedPrekeySig != "" {
		uploadInput := UploadPrekeysInput{
			IdentityPublicKey:  in.IdentityPublicKey,
			IdentitySigningKey: in.IdentitySigningKey,
			SignedPrekeyPublic: in.SignedPrekeyPublic,
			SignedPrekeySig:    in.SignedPrekeySig,
		}
		if err := uploadInput.Validate(); err != nil {
			return fmt.Errorf("crypto.SaveKeyVault: invalid public keys: %w", err)
		}

		// Verify that an existing registered identity (encryption OR signing key) cannot be silently replaced via SaveKeyVault.
		var existingIdPub string
		var existingIdSign sql.NullString
		err = tx.QueryRowContext(ctx, `
			SELECT identity_public_key, identity_signing_key FROM user_keys WHERE user_id = $1 FOR UPDATE
		`, userID).Scan(&existingIdPub, &existingIdSign)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("crypto.SaveKeyVault: check identity key: %w", err)
		}
		if err == nil && existingIdPub != "" && existingIdPub != in.IdentityPublicKey {
			return wrappedSentinelError{
				sentinel: ErrIdentityMismatch,
				msg:      "identity replacement requires password authentication via /crypto/identity/replace",
			}
		}
		if err == nil && existingIdSign.Valid && existingIdSign.String != "" && existingIdSign.String != in.IdentitySigningKey {
			return wrappedSentinelError{
				sentinel: ErrIdentityMismatch,
				msg:      "identity signing key replacement requires password authentication via /crypto/identity/replace",
			}
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO user_keys (user_id, identity_public_key, identity_signing_key, signed_prekey_public, signed_prekey_sig, updated_at)
			VALUES ($1, $2, $3, $4, $5, now())
			ON CONFLICT (user_id) DO UPDATE SET
				identity_public_key = EXCLUDED.identity_public_key,
				identity_signing_key = EXCLUDED.identity_signing_key,
				signed_prekey_public = EXCLUDED.signed_prekey_public,
				signed_prekey_sig = EXCLUDED.signed_prekey_sig,
				updated_at = now()
		`, userID, in.IdentityPublicKey, in.IdentitySigningKey, in.SignedPrekeyPublic, in.SignedPrekeySig)
		if err != nil {
			return fmt.Errorf("crypto.SaveKeyVault: upsert user_keys: %w", err)
		}
	}

	return tx.Commit()
}
