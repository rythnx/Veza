package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"
	"github.com/rythnx/Veza/backend/internal/crypto"
)

func randomB64(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func generateValidPrekeyBundle() (string, string, string, string) {
	signPub, signPriv, _ := ed25519.GenerateKey(rand.Reader)
	spkPub := make([]byte, 32)
	rand.Read(spkPub)
	sig := ed25519.Sign(signPriv, spkPub)
	idPub := make([]byte, 32)
	rand.Read(idPub)
	return base64.StdEncoding.EncodeToString(idPub),
		base64.StdEncoding.EncodeToString(signPub),
		base64.StdEncoding.EncodeToString(spkPub),
		base64.StdEncoding.EncodeToString(sig)
}

func TestVaultRecovery_V3SchemaAndRoundtrip(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()
	cryptoService := crypto.NewService(database)
	ctx := context.Background()

	userID := uuid.New()
	_, err := database.Exec(`
		INSERT INTO users (id, username, email, password_hash, display_name)
		VALUES ($1, $2, $3, 'hash123', 'V3 Tester')
	`, userID, "v3user_"+userID.String()[:8], "v3user_"+userID.String()[:8]+"@example.com")
	if err != nil {
		t.Fatalf("Failed to create test user: %v", err)
	}

	pwWrapped := randomB64(48)
	pwNonce := randomB64(24)
	recWrapped := randomB64(48)
	recNonce := randomB64(24)
	recSalt := randomB64(16)
	vaultCipher := randomB64(128)
	vaultNonce := randomB64(24)
	vaultSalt := randomB64(16)

	idPub, idSign, spkPub, spkSig := generateValidPrekeyBundle()

	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext:    vaultCipher,
		VaultNonce:         vaultNonce,
		VaultSalt:          vaultSalt,
		VaultVersion:       3,
		PasswordWrappedVek: pwWrapped,
		PasswordWrapNonce:  pwNonce,
		RecoveryWrappedVek: recWrapped,
		RecoveryWrapNonce:  recNonce,
		RecoverySalt:       recSalt,
		IdentityPublicKey:  idPub,
		IdentitySigningKey: idSign,
		SignedPrekeyPublic: spkPub,
		SignedPrekeySig:    spkSig,
	})
	if err != nil {
		t.Fatalf("SaveKeyVault failed for V3 vault: %v", err)
	}

	vault, err := cryptoService.GetKeyVault(ctx, userID)
	if err != nil {
		t.Fatalf("GetKeyVault failed: %v", err)
	}
	if !vault.HasVault {
		t.Fatalf("Expected HasVault=true")
	}
	if vault.VaultVersion != 3 {
		t.Errorf("Expected VaultVersion 3, got %d", vault.VaultVersion)
	}
	if vault.PasswordWrappedVek != pwWrapped {
		t.Errorf("PasswordWrappedVek mismatch: got %q, want %q", vault.PasswordWrappedVek, pwWrapped)
	}
	if vault.PasswordWrapNonce != pwNonce {
		t.Errorf("PasswordWrapNonce mismatch: got %q, want %q", vault.PasswordWrapNonce, pwNonce)
	}
	if vault.RecoveryWrappedVek != recWrapped {
		t.Errorf("RecoveryWrappedVek mismatch: got %q, want %q", vault.RecoveryWrappedVek, recWrapped)
	}
	if vault.RecoveryWrapNonce != recNonce {
		t.Errorf("RecoveryWrapNonce mismatch: got %q, want %q", vault.RecoveryWrapNonce, recNonce)
	}
	if vault.RecoverySalt != recSalt {
		t.Errorf("RecoverySalt mismatch: got %q, want %q", vault.RecoverySalt, recSalt)
	}
}

func TestVaultRecovery_VersionDowngradeRejection(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()
	cryptoService := crypto.NewService(database)
	ctx := context.Background()

	userID := uuid.New()
	_, err := database.Exec(`
		INSERT INTO users (id, username, email, password_hash, display_name)
		VALUES ($1, $2, $3, 'hash123', 'V3 Tester')
	`, userID, "v3down_"+userID.String()[:8], "v3down_"+userID.String()[:8]+"@example.com")
	if err != nil {
		t.Fatalf("Failed to create user: %v", err)
	}

	// 1. Save V3 vault
	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext:    randomB64(128),
		VaultNonce:         randomB64(24),
		VaultSalt:          randomB64(16),
		VaultVersion:       3,
		PasswordWrappedVek: randomB64(48),
		PasswordWrapNonce:  randomB64(24),
	})
	if err != nil {
		t.Fatalf("Initial V3 SaveKeyVault failed: %v", err)
	}

	// 2. Attempt downgrade to V2
	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext: randomB64(128),
		VaultNonce:      randomB64(24),
		VaultSalt:       randomB64(16),
		VaultVersion:    2,
	})
	if err == nil {
		t.Fatalf("Expected SaveKeyVault to reject downgrade to V2, but it succeeded")
	}
	if expected := "cannot downgrade existing vault version 3 to version 2"; err.Error() != expected {
		t.Errorf("Unexpected error message: %v, want %s", err, expected)
	}

	// 3. Verify vault version is still 3
	vault, err := cryptoService.GetKeyVault(ctx, userID)
	if err != nil {
		t.Fatalf("GetKeyVault failed: %v", err)
	}
	if vault.VaultVersion != 3 {
		t.Errorf("Vault version changed after rejected downgrade! Got %d, want 3", vault.VaultVersion)
	}
}

func TestVaultRecovery_PasswordUpdatePreservesRecoveryWrap(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()
	cryptoService := crypto.NewService(database)
	ctx := context.Background()

	userID := uuid.New()
	_, err := database.Exec(`
		INSERT INTO users (id, username, email, password_hash, display_name)
		VALUES ($1, $2, $3, 'hash123', 'V3 Tester')
	`, userID, "v3pwup_"+userID.String()[:8], "v3pwup_"+userID.String()[:8]+"@example.com")
	if err != nil {
		t.Fatalf("Failed to create user: %v", err)
	}

	recWrapped := randomB64(48)
	recNonce := randomB64(24)
	recSalt := randomB64(16)
	originalCipher := randomB64(128)
	originalNonce := randomB64(24)

	// Step 1: User sets up V3 vault with recovery key
	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext:    originalCipher,
		VaultNonce:         originalNonce,
		VaultSalt:          randomB64(16),
		VaultVersion:       3,
		PasswordWrappedVek: randomB64(48),
		PasswordWrapNonce:  randomB64(24),
		RecoveryWrappedVek: recWrapped,
		RecoveryWrapNonce:  recNonce,
		RecoverySalt:       recSalt,
	})
	if err != nil {
		t.Fatalf("Initial setup failed: %v", err)
	}

	// Step 2: User changes password. Frontend re-wraps VEK with new password and posts
	// with empty RecoveryWrappedVek (since recovery key wasn't touched).
	newPwWrapped := randomB64(48)
	newPwNonce := randomB64(24)
	newSalt := randomB64(16)

	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext:    originalCipher,
		VaultNonce:         originalNonce,
		VaultSalt:          newSalt,
		VaultVersion:       3,
		PasswordWrappedVek: newPwWrapped,
		PasswordWrapNonce:  newPwNonce,
		RecoveryWrappedVek: "", // empty - should preserve existing
		RecoveryWrapNonce:  "",
	})
	if err != nil {
		t.Fatalf("Password update failed: %v", err)
	}

	// Step 3: Verify that RecoveryWrappedVek is untouched!
	vault, err := cryptoService.GetKeyVault(ctx, userID)
	if err != nil {
		t.Fatalf("GetKeyVault failed: %v", err)
	}
	if vault.PasswordWrappedVek != newPwWrapped {
		t.Errorf("PasswordWrappedVek not updated: got %q, want %q", vault.PasswordWrappedVek, newPwWrapped)
	}
	if vault.RecoveryWrappedVek != recWrapped {
		t.Errorf("RecoveryWrappedVek was overwritten! Got %q, want %q", vault.RecoveryWrappedVek, recWrapped)
	}
	if vault.RecoveryWrapNonce != recNonce {
		t.Errorf("RecoveryWrapNonce was overwritten! Got %q, want %q", vault.RecoveryWrapNonce, recNonce)
	}
	if vault.RecoverySalt != recSalt {
		t.Errorf("RecoverySalt was overwritten! Got %q, want %q", vault.RecoverySalt, recSalt)
	}
}

func TestVaultRecovery_RecoveryKeyUpdatePreservesPasswordWrap(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()
	cryptoService := crypto.NewService(database)
	ctx := context.Background()

	userID := uuid.New()
	_, err := database.Exec(`
		INSERT INTO users (id, username, email, password_hash, display_name)
		VALUES ($1, $2, $3, 'hash123', 'V3 Tester')
	`, userID, "v3recup_"+userID.String()[:8], "v3recup_"+userID.String()[:8]+"@example.com")
	if err != nil {
		t.Fatalf("Failed to create user: %v", err)
	}

	pwWrapped := randomB64(48)
	pwNonce := randomB64(24)
	originalCipher := randomB64(128)
	originalNonce := randomB64(24)

	// Step 1: User sets up V3 vault with password wrap only
	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext:    originalCipher,
		VaultNonce:         originalNonce,
		VaultSalt:          randomB64(16),
		VaultVersion:       3,
		PasswordWrappedVek: pwWrapped,
		PasswordWrapNonce:  pwNonce,
	})
	if err != nil {
		t.Fatalf("Initial setup failed: %v", err)
	}

	// Step 2: User rotates/adds recovery key, posting new recovery wrap with empty password wrap
	newRecWrapped := randomB64(48)
	newRecNonce := randomB64(24)
	newRecSalt := randomB64(16)

	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext:    originalCipher,
		VaultNonce:         originalNonce,
		VaultSalt:          randomB64(16),
		VaultVersion:       3,
		PasswordWrappedVek: "", // empty - should preserve existing
		PasswordWrapNonce:  "",
		RecoveryWrappedVek: newRecWrapped,
		RecoveryWrapNonce:  newRecNonce,
		RecoverySalt:       newRecSalt,
	})
	if err != nil {
		t.Fatalf("Recovery key update failed: %v", err)
	}

	// Step 3: Verify that PasswordWrappedVek is preserved!
	vault, err := cryptoService.GetKeyVault(ctx, userID)
	if err != nil {
		t.Fatalf("GetKeyVault failed: %v", err)
	}
	if vault.PasswordWrappedVek != pwWrapped {
		t.Errorf("PasswordWrappedVek was overwritten! Got %q, want %q", vault.PasswordWrappedVek, pwWrapped)
	}
	if vault.RecoveryWrappedVek != newRecWrapped {
		t.Errorf("RecoveryWrappedVek not updated: got %q, want %q", vault.RecoveryWrappedVek, newRecWrapped)
	}
}

func TestVaultRecovery_PreventSilentIdentityTampering(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()
	cryptoService := crypto.NewService(database)
	ctx := context.Background()

	userID := uuid.New()
	_, err := database.Exec(`
		INSERT INTO users (id, username, email, password_hash, display_name)
		VALUES ($1, $2, $3, 'hash123', 'V3 Tester')
	`, userID, "v3tamper_"+userID.String()[:8], "v3tamper_"+userID.String()[:8]+"@example.com")
	if err != nil {
		t.Fatalf("Failed to create user: %v", err)
	}

	idPubA, idSignA, spkPubA, spkSigA := generateValidPrekeyBundle()
	idPubB, idSignB, spkPubB, spkSigB := generateValidPrekeyBundle()

	// Step 1: Legitimate registration of public key A
	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext:    randomB64(128),
		VaultNonce:         randomB64(24),
		VaultSalt:          randomB64(16),
		VaultVersion:       3,
		PasswordWrappedVek: randomB64(48),
		PasswordWrapNonce:  randomB64(24),
		IdentityPublicKey:  idPubA,
		IdentitySigningKey: idSignA,
		SignedPrekeyPublic: spkPubA,
		SignedPrekeySig:    spkSigA,
	})
	if err != nil {
		t.Fatalf("Initial SaveKeyVault failed: %v", err)
	}

	// Step 2: Attacker attempts to replace public key with key B via SaveKeyVault
	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext:    randomB64(128),
		VaultNonce:         randomB64(24),
		VaultSalt:          randomB64(16),
		VaultVersion:       3,
		PasswordWrappedVek: randomB64(48),
		PasswordWrapNonce:  randomB64(24),
		IdentityPublicKey:  idPubB,
		IdentitySigningKey: idSignB,
		SignedPrekeyPublic: spkPubB,
		SignedPrekeySig:    spkSigB,
	})
	if err == nil {
		t.Fatalf("Expected SaveKeyVault to reject silent identity public key replacement, but it succeeded")
	}
	expected := "identity replacement requires password authentication via /crypto/prekeys/replace-identity"
	if err.Error() != expected {
		t.Errorf("Unexpected error: %v, want %s", err, expected)
	}
}

func TestVaultRecovery_ClearPasswordWrapForZeroKnowledge(t *testing.T) {
	database := getRuntimeDB(t)
	defer database.Close()
	cryptoService := crypto.NewService(database)
	ctx := context.Background()

	userID := uuid.New()
	_, err := database.Exec(`
		INSERT INTO users (id, username, email, password_hash, display_name)
		VALUES ($1, $2, $3, 'hash123', 'V3 Tester')
	`, userID, "v3clear_"+userID.String()[:8], "v3clear_"+userID.String()[:8]+"@example.com")
	if err != nil {
		t.Fatalf("Failed to create user: %v", err)
	}

	pwWrapped := randomB64(48)
	pwNonce := randomB64(24)
	recWrapped := randomB64(48)
	recNonce := randomB64(24)
	originalCipher := randomB64(128)
	originalNonce := randomB64(24)

	// Step 1: User initially had a password wrap and recovery wrap
	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext:    originalCipher,
		VaultNonce:         originalNonce,
		VaultSalt:          randomB64(16),
		VaultVersion:       3,
		PasswordWrappedVek: pwWrapped,
		PasswordWrapNonce:  pwNonce,
		RecoveryWrappedVek: recWrapped,
		RecoveryWrapNonce:  recNonce,
	})
	if err != nil {
		t.Fatalf("Initial setup failed: %v", err)
	}

	// Verify it was saved
	v1, err := cryptoService.GetKeyVault(ctx, userID)
	if err != nil || v1.PasswordWrappedVek != pwWrapped {
		t.Fatalf("Failed to verify initial password wrap: %v", err)
	}

	// Step 2: ClearPasswordWrap is requested to ensure Zero-Knowledge
	err = cryptoService.SaveKeyVault(ctx, userID, crypto.SaveVaultInput{
		VaultCiphertext:    originalCipher,
		VaultNonce:         originalNonce,
		VaultVersion:       3,
		ClearPasswordWrap:  true,
		RecoveryWrappedVek: recWrapped,
		RecoveryWrapNonce:  recNonce,
	})
	if err != nil {
		t.Fatalf("SaveKeyVault with ClearPasswordWrap failed: %v", err)
	}

	// Step 3: Verify that password_wrapped_vek is empty while recovery wrap is preserved
	v2, err := cryptoService.GetKeyVault(ctx, userID)
	if err != nil {
		t.Fatalf("GetKeyVault failed: %v", err)
	}
	if v2.PasswordWrappedVek != "" {
		t.Errorf("Expected PasswordWrappedVek to be cleared, got %q", v2.PasswordWrappedVek)
	}
	if v2.PasswordWrapNonce != "" {
		t.Errorf("Expected PasswordWrapNonce to be cleared, got %q", v2.PasswordWrapNonce)
	}
	if v2.RecoveryWrappedVek != recWrapped {
		t.Errorf("Expected RecoveryWrappedVek to be preserved, got %q, want %q", v2.RecoveryWrappedVek, recWrapped)
	}
}
