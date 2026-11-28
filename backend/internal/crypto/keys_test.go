package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

func makeTestKey(size int) string {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i % 256)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func makeAuthenticKeyPairAndSignature() (idPubB64, idSignPubB64, spkPubB64, validSigB64 string) {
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

func TestUploadPrekeysInputValidation(t *testing.T) {
	idPub, idSignPub, spkPub, validSig := makeAuthenticKeyPairAndSignature()
	valid32 := makeTestKey(32)
	invalid20 := makeTestKey(20)

	tests := []struct {
		name    string
		input   UploadPrekeysInput
		wantErr bool
	}{
		{
			name: "valid prekeys input with signing key and OTPKs",
			input: UploadPrekeysInput{
				IdentityPublicKey:  idPub,
				IdentitySigningKey: idSignPub,
				SignedPrekeyPublic: spkPub,
				SignedPrekeySig:    validSig,
				OneTimePrekeys:     []string{valid32, valid32},
			},
			wantErr: false,
		},
		{
			name: "missing signing key must be rejected (fail-closed)",
			input: UploadPrekeysInput{
				IdentityPublicKey:  idPub,
				IdentitySigningKey: "", // missing
				SignedPrekeyPublic: spkPub,
				SignedPrekeySig:    validSig,
			},
			wantErr: true,
		},
		{
			name: "forged signature must be rejected",
			input: UploadPrekeysInput{
				IdentityPublicKey:  idPub,
				IdentitySigningKey: idSignPub,
				SignedPrekeyPublic: spkPub,
				SignedPrekeySig:    makeTestKey(64), // fake random signature
			},
			wantErr: true,
		},
		{
			name: "missing identity public key",
			input: UploadPrekeysInput{
				IdentitySigningKey: idSignPub,
				SignedPrekeyPublic: spkPub,
				SignedPrekeySig:    validSig,
			},
			wantErr: true,
		},
		{
			name: "invalid identity public key length (20 bytes)",
			input: UploadPrekeysInput{
				IdentityPublicKey:  invalid20,
				IdentitySigningKey: idSignPub,
				SignedPrekeyPublic: spkPub,
				SignedPrekeySig:    validSig,
			},
			wantErr: true,
		},
		{
			name: "invalid signed prekey sig length (not 64 bytes)",
			input: UploadPrekeysInput{
				IdentityPublicKey:  idPub,
				IdentitySigningKey: idSignPub,
				SignedPrekeyPublic: spkPub,
				SignedPrekeySig:    valid32, // only 32 bytes instead of 64
			},
			wantErr: true,
		},
		{
			name: "invalid base64 encoding",
			input: UploadPrekeysInput{
				IdentityPublicKey:  "not-valid-base64!@#$",
				IdentitySigningKey: idSignPub,
				SignedPrekeyPublic: spkPub,
				SignedPrekeySig:    validSig,
			},
			wantErr: true,
		},
		{
			name: "too many one time prekeys (exceeds 50)",
			input: UploadPrekeysInput{
				IdentityPublicKey:  idPub,
				IdentitySigningKey: idSignPub,
				SignedPrekeyPublic: spkPub,
				SignedPrekeySig:    validSig,
				OneTimePrekeys:     make([]string, 51),
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.input.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestPrekeyBundleJSONSerialization(t *testing.T) {
	testID := uuid.New()
	valid32 := makeTestKey(32)
	valid64 := makeTestKey(64)

	// 1. Without OneTimePrekey
	bundleNoOTPK := PrekeyBundle{
		UserID:             testID,
		IdentityPublicKey:  valid32,
		IdentitySigningKey: valid32,
		SignedPrekeyPublic: valid32,
		SignedPrekeySig:    valid64,
		OneTimePrekey:      nil,
	}

	bytesNoOTPK, err := json.Marshal(bundleNoOTPK)
	if err != nil {
		t.Fatalf("Marshal without OTPK failed: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(bytesNoOTPK, &parsed); err != nil {
		t.Fatalf("Unmarshal map failed: %v", err)
	}

	if _, exists := parsed["one_time_prekey"]; exists {
		t.Errorf("expected one_time_prekey to be omitted, got %v", parsed["one_time_prekey"])
	}

	// 2. With OneTimePrekey
	otpk := valid32
	bundleWithOTPK := PrekeyBundle{
		UserID:             testID,
		IdentityPublicKey:  valid32,
		IdentitySigningKey: valid32,
		SignedPrekeyPublic: valid32,
		SignedPrekeySig:    valid64,
		OneTimePrekey:      &otpk,
	}

	bytesWithOTPK, err := json.Marshal(bundleWithOTPK)
	if err != nil {
		t.Fatalf("Marshal with OTPK failed: %v", err)
	}

	var parsedWithOTPK map[string]any
	if err := json.Unmarshal(bytesWithOTPK, &parsedWithOTPK); err != nil {
		t.Fatalf("Unmarshal map failed: %v", err)
	}

	if parsedWithOTPK["one_time_prekey"] != otpk {
		t.Errorf("expected one_time_prekey %q, got %v", otpk, parsedWithOTPK["one_time_prekey"])
	}
}
