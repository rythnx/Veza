/**
 * VEZA Client-Side End-to-End Encryption (E2EE) Engine — v3.0 Protocol
 *
 * Implements:
 *   - Ed25519 Cryptographic Identity Signing & Signature Verification (@noble/curves/ed25519)
 *   - X25519 Authenticated Diffie-Hellman Key Agreement (@noble/curves/ed25519)
 *   - Fail-Closed Prekey Bundle Verification (missing key/sig, wrong length, bad base64, invalid sig)
 *   - Persistent Trust-On-First-Use (TOFU) Contact Identity Pinning (tofuPinStore)
 *   - Deterministic 12-digit Safety Number derivation binding both X25519 and Ed25519 keys
 *   - Version 3 Message Binding with AEAD Associated Data (AAD: conv_id, sender_id, recipient_id)
 *   - Sender Authenticated Signatures preventing cross-conversation and cross-sender replays
 *   - Persistent Key Storage & Passphrase-Based Key Backup/Restore (keyStorage)
 *   - Automatic Deletion of consumed One-Time Prekey (OTPK) private keys
 *   - Multi-Device Identity Mismatch Detection & Password-Authenticated Identity Replacement
 *
 * Private keys NEVER leave the user's browser device.
 */

import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { pbkdf2 } from '@noble/hashes/pbkdf2.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { apiClient, ApiClient } from '../api/apiClient.ts'
import { keyStorage } from './keyStorage.ts'
import { tofuPinStore, KeyPinningMismatchError } from './tofuPinStore.ts'
import {
  idbGet,
  idbGetAllKeys,
  idbDelete,
  STORE_IDENTITIES,
  STORE_OTPKS,
  STORE_CONTENT_KEYS,
  STORE_TOFU_PINS,
} from './cryptoDb.ts'

export { KeyPinningMismatchError }

export interface ServerKeyVaultResponse {
  has_vault: boolean
  vault_ciphertext?: string
  vault_nonce?: string
  vault_salt?: string
  vault_version?: number
  password_wrapped_vek?: string
  password_wrap_nonce?: string
  recovery_wrapped_vek?: string
  recovery_wrap_nonce?: string
  recovery_salt?: string
  identity_public_key?: string
  identity_signing_key?: string
  signed_prekey_public?: string
  signed_prekey_sig?: string
  updated_at?: string
}

/**
 * Formats a 32-byte raw recovery key into an easily human-readable 64-hex-character token:
 * VEZA-RCVR-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
 */
export function formatRecoveryKey(bytes: Uint8Array | { rawBytes: Uint8Array }): string {
  const b = bytes && typeof bytes === 'object' && !(bytes instanceof Uint8Array) && 'rawBytes' in bytes ? (bytes as { rawBytes: Uint8Array }).rawBytes : (bytes as Uint8Array)
  let hex = ''
  for (let i = 0; i < b.length; i++) {
    hex += b[i]!.toString(16).padStart(2, '0').toUpperCase()
  }
  const groups: string[] = []
  for (let i = 0; i < hex.length; i += 4) {
    groups.push(hex.slice(i, i + 4))
  }
  return `VEZA-RCVR-${groups.join('-')}`
}

/**
 * Parses and validates a formatted recovery key string, returning the raw 32-byte entropy.
 */
export function parseRecoveryKey(input: string): Uint8Array {
  const clean = input
    .trim()
    .toUpperCase()
    .replace(/^VEZA-RCVR-?/, '')
    .replace(/[^0-9A-F]/g, '')
  if (clean.length !== 64) {
    throw new Error('Invalid recovery key: must be a 64-character hexadecimal key (256-bit entropy)')
  }
  const bytes = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

/**
 * Generates a high-entropy 256-bit recovery key for account key vault recovery.
 */
export function generateRecoveryKey(): { recoveryKey: string; rawBytes: Uint8Array } {
  const rawBytes = crypto.getRandomValues(new Uint8Array(32))
  const recoveryKey = formatRecoveryKey(rawBytes)
  return { recoveryKey, rawBytes }
}

/**
 * Derives a Recovery Encryption Key (REK) from a raw 32-byte recovery key using PBKDF2-SHA-256.
 */
export function deriveRekFromRawKey(rawKey: Uint8Array): Uint8Array {
  const domainSalt = new TextEncoder().encode('VEZA-RECOVERY-KEY-v3')
  return pbkdf2(sha256, rawKey, domainSalt, { c: 100000, dkLen: 32 })
}

/**
 * Derives a Recovery Encryption Key (REK) from a human-entered recovery passphrase.
 */
export function deriveRekFromPassphrase(passphrase: string, salt: Uint8Array): Uint8Array {
  return pbkdf2(sha256, passphrase.trim(), salt, { c: 600000, dkLen: 32 })
}

/**
 * Derives a Password Encryption Key (PEK) from an account password and 16-byte random salt.
 */
export function derivePek(password: string, salt: Uint8Array): Uint8Array {
  return pbkdf2(sha256, password.trim(), salt, { c: 600000, dkLen: 32 })
}

export function wrapVek(vek: Uint8Array, wrappingKey: Uint8Array): { wrappedVek: string; nonce: string } {
  const nonce = crypto.getRandomValues(new Uint8Array(24))
  const cipher = xchacha20poly1305(wrappingKey, nonce).encrypt(vek)
  return { wrappedVek: bytesToBase64(cipher), nonce: bytesToBase64(nonce) }
}

export function unwrapVek(wrappedVek: string, nonce: string, wrappingKey: Uint8Array): Uint8Array {
  const cipherBytes = base64ToBytes(wrappedVek)
  const nonceBytes = base64ToBytes(nonce)
  return xchacha20poly1305(wrappingKey, nonceBytes).decrypt(cipherBytes)
}

export type DecryptionErrorCode =
  | 'key_unavailable'
  | 'unsupported_version'
  | 'invalid_signature'
  | 'auth_failed'

export class E2EEDecryptionError extends Error {
  public readonly code: DecryptionErrorCode
  constructor(code: DecryptionErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'E2EEDecryptionError'
    this.code = code
  }
}

// In-memory content key and plaintext caches for instant historical message decryption across switches/re-renders
const contentKeyMemoryCache = new Map<string, Uint8Array>()
const plaintextMemoryCache = new Map<string, string>()
const verifiedSignatureCache = new Set<string>()

export interface PrekeyBundleResponse {
  user_id: string
  identity_public_key: string // X25519 base64
  identity_signing_key?: string // Ed25519 base64 (required in v3)
  signed_prekey_public: string // X25519 base64
  signed_prekey_sig: string // Ed25519 signature base64
  one_time_prekey?: string // X25519 base64 (consumed on fetch)
}

export interface EncryptedPayload {
  is_encrypted: boolean
  ciphertext: string
  ephemeral_key: string
  nonce: string
}

export interface StoredKeypair {
  publicKey: string
  privateKey: string
}

export interface DeviceIdentity {
  x25519: StoredKeypair
  ed25519: StoredKeypair
  signedPrekey: StoredKeypair & { signature: string }
}

// ─── Helpers: Base64 / Bytes ──────────────────────────────────────────────────

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]!)
  }
  return btoa(binary)
}

export function base64ToBytes(base64: string): Uint8Array {
  if (typeof base64 !== 'string' || base64.trim() === '') {
    throw new Error('Invalid base64: input must be a non-empty string')
  }
  const clean = base64.trim()
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) {
    throw new Error('Invalid base64 encoding: illegal characters or malformed padding detected')
  }
  try {
    const binary = atob(clean)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i)
    }
    return bytes
  } catch (e) {
    throw new Error(`Invalid base64 decoding: ${e instanceof Error ? e.message : 'malformed input'}`, { cause: e })
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer
}

// HKDF-SHA-256 Key Derivation using pure JS @noble/hashes (runs in all environments: LAN, HTTP, HTTPS)
async function hkdfDerive(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length = 32): Promise<Uint8Array> {
  return hkdf(sha256, ikm, salt, info, length)
}

// ─── Crypto Service ───────────────────────────────────────────────────────────

export class CryptoService {
  private identity: DeviceIdentity | null = null
  private prekeyCache = new Map<string, { bundle: PrekeyBundleResponse; expiresAt: number }>()
  private client: ApiClient
  private currentUserId: string = ''
  private lastGeneratedRecoveryKey: string | null = null

  constructor(client: ApiClient = apiClient) {
    this.client = client
    tofuPinStore.setOnKeyChangeAccepted((uid) => this.invalidatePeerCache(uid))
    if (typeof window !== 'undefined' && typeof localStorage !== 'undefined') {
      const stored = localStorage.getItem('veza_user_id')
      if (stored) {
        this.currentUserId = stored
        keyStorage.setCurrentUserId(stored)
        tofuPinStore.setCurrentUserId(stored)
      } else {
        keyStorage.setCurrentUserId(null)
        tofuPinStore.setCurrentUserId(null)
      }
    }
  }

  public setCurrentUserId(userId: string): void {
    if (this.currentUserId && this.currentUserId !== userId) {
      this.clearUserContext()
    }
    this.currentUserId = userId
    keyStorage.setCurrentUserId(userId)
    tofuPinStore.setCurrentUserId(userId)
    if (typeof window !== 'undefined' && userId) {
      localStorage.setItem('veza_user_id', userId)
    }
  }

  public getLastGeneratedRecoveryKey(): string | null {
    return this.lastGeneratedRecoveryKey
  }

  public consumeLastGeneratedRecoveryKey(): string | null {
    const key = this.lastGeneratedRecoveryKey
    this.lastGeneratedRecoveryKey = null
    return key
  }

  public invalidatePeerCache(userId: string): void {
    this.prekeyCache.delete(userId)
    this.senderSigningKeyCache.delete(userId)
  }

  public clearUserContext(): void {
    this.identity = null
    this.currentUserId = ''
    this.lastGeneratedRecoveryKey = null
    this.prekeyCache.clear()
    this.senderSigningKeyCache.clear()
    contentKeyMemoryCache.clear()
    plaintextMemoryCache.clear()
    verifiedSignatureCache.clear()
    keyStorage.clearInMemoryState()
    tofuPinStore.setCurrentUserId(null)
    if (typeof window !== 'undefined' && window.localStorage) {
      localStorage.removeItem('veza_user_id')
    }
  }

  public resetSession(): void {
    this.clearUserContext()
  }

  /**
   * Purges account-scoped cryptographic keys, OTPKs, content keys, and TOFU pins
   * from IndexedDB and localStorage without affecting other local accounts.
   */
  public async purgeUserData(userId?: string): Promise<void> {
    const target = userId || this.getCurrentUserId()
    this.clearUserContext()
    if (!target) return

    const prefix = `${target}:`
    const stores = [STORE_IDENTITIES, STORE_OTPKS, STORE_CONTENT_KEYS, STORE_TOFU_PINS]
    for (const store of stores) {
      try {
        const keys = await idbGetAllKeys(store)
        for (const k of keys) {
          if (k.startsWith(prefix)) {
            await idbDelete(store, k)
          }
        }
      } catch {
        // non-blocking
      }
    }

    try {
      const legacyOwner = await idbGet<string>(STORE_IDENTITIES, 'legacy:owner_binding')
      if (legacyOwner === target) {
        await idbDelete(STORE_IDENTITIES, 'legacy:owner_binding')
      }
    } catch {
      // non-blocking
    }

    if (typeof window !== 'undefined' && window.localStorage) {
      try {
        const lsPrefixes = [
          `veza_tofu_pin_${prefix}`,
          `veza_pin_${prefix}`,
          `veza_e2ee_identity_enc_${target}`,
        ]
        const toRemove: string[] = []
        for (let i = 0; i < localStorage.length; i++) {
          const k = localStorage.key(i)
          if (k && lsPrefixes.some((p) => k.startsWith(p))) {
            toRemove.push(k)
          }
        }
        toRemove.forEach((k) => localStorage.removeItem(k))
      } catch {
        // ignore
      }
    }
  }

  public getCurrentUserId(): string {
    if (!this.currentUserId && typeof window !== 'undefined') {
      const stored = localStorage.getItem('veza_user_id')
      if (stored) {
        this.currentUserId = stored
        keyStorage.setCurrentUserId(stored)
        tofuPinStore.setCurrentUserId(stored)
      }
    }
    return this.currentUserId
  }

  /**
   * Initializes or loads the user's device identity keypairs using persistent storage.
   */
  public async ensureIdentityKeys(): Promise<DeviceIdentity> {
    if (this.identity) return this.identity

    const uid = this.getCurrentUserId()
    // Try loading existing identity from persistent storage (IndexedDB / localStorage)
    const stored = await keyStorage.loadIdentity(uid || undefined)
    if (stored) {
      this.identity = stored
      return this.identity
    }

    // Generate fresh device identity
    const xPriv = crypto.getRandomValues(new Uint8Array(32))
    const xPub = x25519.getPublicKey(xPriv)

    const edPriv = crypto.getRandomValues(new Uint8Array(32))
    const edPub = ed25519.getPublicKey(edPriv)

    const spkPriv = crypto.getRandomValues(new Uint8Array(32))
    const spkPub = x25519.getPublicKey(spkPriv)
    const spkSig = ed25519.sign(spkPub, edPriv)

    this.identity = {
      x25519: { publicKey: bytesToBase64(xPub), privateKey: bytesToBase64(xPriv) },
      ed25519: { publicKey: bytesToBase64(edPub), privateKey: bytesToBase64(edPriv) },
      signedPrekey: {
        publicKey: bytesToBase64(spkPub),
        privateKey: bytesToBase64(spkPriv),
        signature: bytesToBase64(spkSig),
      },
    }

    await keyStorage.saveIdentity(this.identity, uid || undefined)
    return this.identity
  }

  /**
   * Checks if local encryption keys exist on this device.
   */
  public async hasLocalKeys(): Promise<boolean> {
    const uid = this.getCurrentUserId()
    const id = await keyStorage.loadIdentity(uid || undefined)
    return !!(id?.x25519?.privateKey && id?.ed25519?.privateKey && id?.signedPrekey?.privateKey)
  }

  /**
   * Returns the local device identity public keys, or null if keys do not exist.
   */
  public async getLocalIdentity(): Promise<{ x25519PublicKey: string; ed25519PublicKey: string } | null> {
    const uid = this.getCurrentUserId()
    const id = this.identity ?? await keyStorage.loadIdentity(uid || undefined)
    if (!id) return null
    return {
      x25519PublicKey: id.x25519.publicKey,
      ed25519PublicKey: id.ed25519.publicKey,
    }
  }

  /**
   * Queries the backend to determine if the server already has a registered identity for this user.
   * Strictly distinguishes 3 states:
   *   1. 'synced' - registered and matches local keys (or no server identity yet)
   *   2. 'mismatch_or_missing' - server has identity but local keys missing or divergent
   *   3. 'unreachable' - server/network failed; NEVER collapsed into missing or synced!
   */
  public async checkIdentityStatus(): Promise<{
    state: 'synced' | 'mismatch_or_missing' | 'unreachable'
    hasRegisteredIdentity: boolean
    identityPublicKey?: string
    identitySigningKey?: string
    error?: string
  }> {
    try {
      const res = await this.client.get<{
        has_registered_identity: boolean
        identity_public_key?: string
        identity_signing_key?: string
      }>('/crypto/identity/status')

      const hasReg = !!res?.has_registered_identity
      if (!hasReg) {
        return {
          state: 'synced',
          hasRegisteredIdentity: false,
        }
      }

      const local = await this.getLocalIdentity()
      if (!local) {
        return {
          state: 'mismatch_or_missing',
          hasRegisteredIdentity: true,
          identityPublicKey: res?.identity_public_key,
          identitySigningKey: res?.identity_signing_key,
        }
      }

      const matchPub = !res?.identity_public_key || local.x25519PublicKey === res.identity_public_key
      const matchSig = !res?.identity_signing_key || local.ed25519PublicKey === res.identity_signing_key

      return {
        state: matchPub && matchSig ? 'synced' : 'mismatch_or_missing',
        hasRegisteredIdentity: true,
        identityPublicKey: res?.identity_public_key,
        identitySigningKey: res?.identity_signing_key,
      }
    } catch (e) {
      console.warn('Failed to query identity status (server unreachable):', e)
      return {
        state: 'unreachable',
        hasRegisteredIdentity: false,
        error: e instanceof Error ? e.message : 'Network error',
      }
    }
  }

  /**
   * Checks whether the local keys are strictly in sync with the server's registered public identity.
   * If server is unreachable, returns true (preserves local keys without prompting destructive reset).
   * If mismatch_or_missing, returns false (triggers authenticated recovery).
   */
  public async isIdentityInSync(): Promise<boolean> {
    const status = await this.checkIdentityStatus()
    if (status.state === 'unreachable') {
      return true
    }
    return status.state === 'synced'
  }

  /**
   * Account-Linked Encrypted Key Vault Synchronization (v3 Zero-Knowledge Decoupled Architecture).
   * Decouples account password authentication from cryptographic vault encryption.
   * Vault keys (VEK) are randomly generated 256-bit symmetric keys, wrapped ONLY by:
   *   - Dedicated Recovery Key (REK: high-entropy 256-bit key or client-only passphrase)
   * The account password is used solely for session authentication and is NEVER used to wrap
   * the VEK on the server.
   * Any legacy password wrap on the server is automatically and permanently purged.
   */
  public async syncAccountKeyVault(
    email: string,
    passwordOrPassphrase?: string,
    options?: { recoveryKey?: string }
  ): Promise<boolean> {
    if (!email) return false
    const cleanEmail = email.trim().toLowerCase()
    const passphrase = passwordOrPassphrase ? passwordOrPassphrase.trim() : ''

    try {
      // Check server for existing encrypted vault
      const res = await this.client.get<ServerKeyVaultResponse>('/crypto/vault').catch(() => null)

      // Case A: V3 Decoupled Vault on Server
      if (res?.has_vault && res.vault_ciphertext && res.vault_nonce && (res.vault_version === 3 || res.password_wrapped_vek)) {
        // Attempt 1: Unlock via Dedicated Recovery Key (REK)
        if (options?.recoveryKey && res.recovery_wrapped_vek && res.recovery_wrap_nonce) {
          try {
            let rek: Uint8Array
            try {
              const rawRec = parseRecoveryKey(options.recoveryKey)
              rek = deriveRekFromRawKey(rawRec)
            } catch {
              const recSalt = res.recovery_salt ? base64ToBytes(res.recovery_salt) : new Uint8Array(16)
              rek = deriveRekFromPassphrase(options.recoveryKey, recSalt)
            }

            const vek = unwrapVek(res.recovery_wrapped_vek, res.recovery_wrap_nonce, rek)
            const cipherBytes = base64ToBytes(res.vault_ciphertext)
            const nonceBytes = base64ToBytes(res.vault_nonce)
            const plainBytes = xchacha20poly1305(vek, nonceBytes).decrypt(cipherBytes)
            const recovered = JSON.parse(new TextDecoder().decode(plainBytes)) as DeviceIdentity

            if (recovered?.x25519?.privateKey && recovered?.ed25519?.privateKey) {
              const xPub = bytesToBase64(x25519.getPublicKey(base64ToBytes(recovered.x25519.privateKey)))
              const edPub = bytesToBase64(ed25519.getPublicKey(base64ToBytes(recovered.ed25519.privateKey)))
              if (xPub !== recovered.x25519.publicKey || edPub !== recovered.ed25519.publicKey) {
                throw new Error('Corrupted vault payload: derived public keys do not match')
              }
              this.identity = recovered
              await keyStorage.saveIdentity(recovered)

              // Purge any legacy password wrap from server
              if (res.password_wrapped_vek) {
                await this.client.post('/crypto/vault', {
                  vault_ciphertext: res.vault_ciphertext,
                  vault_nonce: res.vault_nonce,
                  vault_version: 3,
                  clear_password_wrap: true,
                  password_wrapped_vek: '',
                  password_wrap_nonce: '',
                  recovery_wrapped_vek: res.recovery_wrapped_vek,
                  recovery_wrap_nonce: res.recovery_wrap_nonce,
                  recovery_salt: res.recovery_salt,
                  identity_public_key: recovered.x25519.publicKey,
                  identity_signing_key: recovered.ed25519.publicKey,
                  signed_prekey_public: recovered.signedPrekey.publicKey,
                  signed_prekey_sig: recovered.signedPrekey.signature,
                }).catch(() => {})
              }

              return true
            }
          } catch (recErr) {
            console.warn('Recovery key vault decryption failed:', recErr)
          }
        }

        // Attempt 2: Unlock via Dedicated Client-Only Vault Passphrase (REK)
        if (passphrase && res.recovery_wrapped_vek && res.recovery_wrap_nonce && (res.recovery_salt || res.vault_salt)) {
          try {
            const saltBytes = base64ToBytes(res.recovery_salt || res.vault_salt!)
            const rek = deriveRekFromPassphrase(passphrase, saltBytes)
            const vek = unwrapVek(res.recovery_wrapped_vek, res.recovery_wrap_nonce, rek)
            const cipherBytes = base64ToBytes(res.vault_ciphertext)
            const nonceBytes = base64ToBytes(res.vault_nonce)
            const plainBytes = xchacha20poly1305(vek, nonceBytes).decrypt(cipherBytes)
            const recovered = JSON.parse(new TextDecoder().decode(plainBytes)) as DeviceIdentity

            if (recovered?.x25519?.privateKey && recovered?.ed25519?.privateKey) {
              const xPub = bytesToBase64(x25519.getPublicKey(base64ToBytes(recovered.x25519.privateKey)))
              const edPub = bytesToBase64(ed25519.getPublicKey(base64ToBytes(recovered.ed25519.privateKey)))
              if (xPub !== recovered.x25519.publicKey || edPub !== recovered.ed25519.publicKey) {
                throw new Error('Corrupted vault payload: derived public keys do not match')
              }
              this.identity = recovered
              await keyStorage.saveIdentity(recovered)

              if (res.password_wrapped_vek) {
                await this.client.post('/crypto/vault', {
                  vault_ciphertext: res.vault_ciphertext,
                  vault_nonce: res.vault_nonce,
                  vault_version: 3,
                  clear_password_wrap: true,
                  password_wrapped_vek: '',
                  password_wrap_nonce: '',
                  recovery_wrapped_vek: res.recovery_wrapped_vek,
                  recovery_wrap_nonce: res.recovery_wrap_nonce,
                  recovery_salt: res.recovery_salt,
                  identity_public_key: recovered.x25519.publicKey,
                  identity_signing_key: recovered.ed25519.publicKey,
                  signed_prekey_public: recovered.signedPrekey.publicKey,
                  signed_prekey_sig: recovered.signedPrekey.signature,
                }).catch(() => {})
              }

              return true
            }
          } catch {
            // Not a recovery passphrase; fall through to legacy check
          }
        }

        // Attempt 3: Backward-Compatibility: Legacy Password Wrap on Server (pre-3.1)
        if (passphrase && res.password_wrapped_vek && res.password_wrap_nonce && res.vault_salt) {
          try {
            const saltBytes = base64ToBytes(res.vault_salt)
            const pek = derivePek(passphrase, saltBytes)
            const vek = unwrapVek(res.password_wrapped_vek, res.password_wrap_nonce, pek)
            const cipherBytes = base64ToBytes(res.vault_ciphertext)
            const nonceBytes = base64ToBytes(res.vault_nonce)
            const plainBytes = xchacha20poly1305(vek, nonceBytes).decrypt(cipherBytes)
            const recovered = JSON.parse(new TextDecoder().decode(plainBytes)) as DeviceIdentity

            if (recovered?.x25519?.privateKey && recovered?.ed25519?.privateKey) {
              const xPub = bytesToBase64(x25519.getPublicKey(base64ToBytes(recovered.x25519.privateKey)))
              const edPub = bytesToBase64(ed25519.getPublicKey(base64ToBytes(recovered.ed25519.privateKey)))
              if (xPub !== recovered.x25519.publicKey || edPub !== recovered.ed25519.publicKey) {
                throw new Error('Corrupted vault payload: derived public keys do not match')
              }
              this.identity = recovered
              await keyStorage.saveIdentity(recovered)

              // Migrate to Zero-Knowledge: wrap with recovery key (provided or freshly generated)
              // and PURGE the password wrap from the server!
              let rek: Uint8Array
              let recSaltB64 = ''
              if (options?.recoveryKey) {
                try {
                  const rawRec = parseRecoveryKey(options.recoveryKey)
                  rek = deriveRekFromRawKey(rawRec)
                } catch {
                  const rSalt = crypto.getRandomValues(new Uint8Array(16))
                  rek = deriveRekFromPassphrase(options.recoveryKey, rSalt)
                  recSaltB64 = bytesToBase64(rSalt)
                }
              } else if (res.recovery_wrapped_vek) {
                rek = new Uint8Array(0)
              } else {
                const freshRec = generateRecoveryKey()
                rek = deriveRekFromRawKey(freshRec.rawBytes)
              }

              const recWrapped = rek.length > 0 ? wrapVek(vek, rek) : null

              await this.client.post('/crypto/vault', {
                vault_ciphertext: res.vault_ciphertext,
                vault_nonce: res.vault_nonce,
                vault_version: 3,
                clear_password_wrap: true,
                password_wrapped_vek: '',
                password_wrap_nonce: '',
                recovery_wrapped_vek: recWrapped ? recWrapped.wrappedVek : res.recovery_wrapped_vek,
                recovery_wrap_nonce: recWrapped ? recWrapped.nonce : res.recovery_wrap_nonce,
                recovery_salt: recSaltB64 || res.recovery_salt,
                identity_public_key: recovered.x25519.publicKey,
                identity_signing_key: recovered.ed25519.publicKey,
                signed_prekey_public: recovered.signedPrekey.publicKey,
                signed_prekey_sig: recovered.signedPrekey.signature,
              }).catch(() => {})

              return true
            }
          } catch (pwErr) {
            console.warn('Legacy password vault decryption failed:', pwErr)
          }
        }

        return false
      }

      // Case B: Legacy V2 / V1 Vault on Server -> Decrypt and Migrate to Zero-Knowledge V3
      if (res?.has_vault && res.vault_ciphertext && res.vault_nonce && passphrase) {
        try {
          const cipherBytes = base64ToBytes(res.vault_ciphertext)
          const nonceBytes = base64ToBytes(res.vault_nonce)
          let derivedVaultKey: Uint8Array
          const isV2 = Boolean(res.vault_salt) || (res.vault_version !== undefined && res.vault_version >= 2)

          if (isV2 && res.vault_salt) {
            const saltBytes = base64ToBytes(res.vault_salt)
            derivedVaultKey = pbkdf2(sha256, passphrase, saltBytes, { c: 600000, dkLen: 32 })
          } else {
            const salt = sha256(new TextEncoder().encode(`VEZA-VAULT-v1:${cleanEmail}`))
            derivedVaultKey = pbkdf2(sha256, passphrase, salt, { c: 100000, dkLen: 32 })
          }

          const plainBytes = xchacha20poly1305(derivedVaultKey, nonceBytes).decrypt(cipherBytes)
          const recovered = JSON.parse(new TextDecoder().decode(plainBytes)) as DeviceIdentity

          if (recovered?.x25519?.privateKey && recovered?.ed25519?.privateKey) {
            const xPub = bytesToBase64(x25519.getPublicKey(base64ToBytes(recovered.x25519.privateKey)))
            const edPub = bytesToBase64(ed25519.getPublicKey(base64ToBytes(recovered.ed25519.privateKey)))
            if (xPub !== recovered.x25519.publicKey || edPub !== recovered.ed25519.publicKey) {
              throw new Error('Corrupted legacy vault payload')
            }

            this.identity = recovered
            await keyStorage.saveIdentity(recovered)

            // Safe Non-Destructive Zero-Knowledge V3 Migration:
            const vek = crypto.getRandomValues(new Uint8Array(32))
            const v3Nonce = crypto.getRandomValues(new Uint8Array(24))
            const v3Cipher = xchacha20poly1305(vek, v3Nonce).encrypt(new TextEncoder().encode(JSON.stringify(recovered)))

            let rek: Uint8Array
            let recSaltB64 = ''
            if (options?.recoveryKey) {
              try {
                const rawRec = parseRecoveryKey(options.recoveryKey)
                rek = deriveRekFromRawKey(rawRec)
              } catch {
                const rSalt = crypto.getRandomValues(new Uint8Array(16))
                rek = deriveRekFromPassphrase(options.recoveryKey, rSalt)
                recSaltB64 = bytesToBase64(rSalt)
              }
            } else {
              const freshRec = generateRecoveryKey()
              rek = deriveRekFromRawKey(freshRec.rawBytes)
            }
            const recWrapped = wrapVek(vek, rek)

            // MANDATORY READ-BACK VERIFICATION ROUND-TRIP:
            const testVek = unwrapVek(recWrapped.wrappedVek, recWrapped.nonce, rek)
            const testPlain = xchacha20poly1305(testVek, v3Nonce).decrypt(v3Cipher)
            const testId = JSON.parse(new TextDecoder().decode(testPlain)) as DeviceIdentity
            if (testId.x25519?.publicKey !== recovered.x25519.publicKey) {
              throw new Error('Migration read-back verification failed: public key mismatch. Aborting migration.')
            }

            const saltToPersist = recSaltB64 || bytesToBase64(crypto.getRandomValues(new Uint8Array(16)))

            await this.client.post('/crypto/vault', {
              vault_ciphertext: bytesToBase64(v3Cipher),
              vault_nonce: bytesToBase64(v3Nonce),
              vault_salt: saltToPersist,
              vault_version: 3,
              clear_password_wrap: true,
              password_wrapped_vek: '',
              password_wrap_nonce: '',
              recovery_wrapped_vek: recWrapped.wrappedVek,
              recovery_wrap_nonce: recWrapped.nonce,
              recovery_salt: recSaltB64 || undefined,
              identity_public_key: recovered.x25519.publicKey,
              identity_signing_key: recovered.ed25519.publicKey,
              signed_prekey_public: recovered.signedPrekey.publicKey,
              signed_prekey_sig: recovered.signedPrekey.signature,
            }).catch(() => {})

            return true
          }
        } catch (decryptErr) {
          console.warn('Failed to decrypt legacy account key vault with provided passphrase:', decryptErr)
        }
      }

      // Case C: No Vault Exists on Server (Fresh Setup / Registration)
      if (!res?.has_vault) {
        const id = await this.ensureIdentityKeys()
        const vek = crypto.getRandomValues(new Uint8Array(32))
        const v3Nonce = crypto.getRandomValues(new Uint8Array(24))
        const v3Cipher = xchacha20poly1305(vek, v3Nonce).encrypt(new TextEncoder().encode(JSON.stringify(id)))

        let rek: Uint8Array
        let recSaltB64 = ''
        if (options?.recoveryKey) {
          try {
            const rawRec = parseRecoveryKey(options.recoveryKey)
            rek = deriveRekFromRawKey(rawRec)
          } catch {
            const rSalt = crypto.getRandomValues(new Uint8Array(16))
            rek = deriveRekFromPassphrase(options.recoveryKey, rSalt)
            recSaltB64 = bytesToBase64(rSalt)
          }
        } else if (passphrase) {
          const rSalt = crypto.getRandomValues(new Uint8Array(16))
          rek = deriveRekFromPassphrase(passphrase, rSalt)
          recSaltB64 = bytesToBase64(rSalt)
        } else {
          const freshRec = generateRecoveryKey()
          this.lastGeneratedRecoveryKey = freshRec.recoveryKey
          rek = deriveRekFromRawKey(freshRec.rawBytes)
        }
        const recWrapped = wrapVek(vek, rek)

        const saltToPersist = recSaltB64 || bytesToBase64(crypto.getRandomValues(new Uint8Array(16)))

        await this.client.post('/crypto/vault', {
          vault_ciphertext: bytesToBase64(v3Cipher),
          vault_nonce: bytesToBase64(v3Nonce),
          vault_salt: saltToPersist,
          vault_version: 3,
          clear_password_wrap: true,
          password_wrapped_vek: '',
          password_wrap_nonce: '',
          recovery_wrapped_vek: recWrapped.wrappedVek,
          recovery_wrap_nonce: recWrapped.nonce,
          recovery_salt: recSaltB64 || undefined,
          identity_public_key: id.x25519.publicKey,
          identity_signing_key: id.ed25519.publicKey,
          signed_prekey_public: id.signedPrekey.publicKey,
          signed_prekey_sig: id.signedPrekey.signature,
        })
        await this.publishPrekeyBundle().catch(() => {})
        return true
      }

      return false
    } catch (e) {
      console.warn('syncAccountKeyVault warning:', e)
      return false
    }
  }

  /**
   * Recovers existing E2EE identity keys from the server vault using a dedicated Recovery Key.
   * Derives REK purely client-side, unwraps VEK, decrypts vault_ciphertext, verifies
   * public key invariance, and persists identity to local non-exportable IndexedDB.
   * Does NOT send any recovery secret to the backend, and permanently purges any legacy password wrap.
   */
  public async recoverVaultWithRecoveryKey(
    recoveryKey: string,
    _deprecatedAccountPassword?: string
  ): Promise<{ success: boolean; identity?: DeviceIdentity; error?: string }> {
    void _deprecatedAccountPassword
    if (!recoveryKey || !recoveryKey.trim()) {
      return { success: false, error: 'Recovery key is required' }
    }

    try {
      const res = await this.client.get<ServerKeyVaultResponse>('/crypto/vault').catch(() => null)
      if (!res?.has_vault || !res.vault_ciphertext || !res.vault_nonce) {
        return { success: false, error: 'No encrypted key vault found for this account' }
      }

      if (!res.recovery_wrapped_vek || !res.recovery_wrap_nonce) {
        return { success: false, error: 'Vault does not have a recovery key configured. Please restore from an exported key backup.' }
      }

      let rek: Uint8Array
      try {
        const rawRec = parseRecoveryKey(recoveryKey)
        rek = deriveRekFromRawKey(rawRec)
      } catch {
        const recSalt = res.recovery_salt ? base64ToBytes(res.recovery_salt) : new Uint8Array(16)
        rek = deriveRekFromPassphrase(recoveryKey, recSalt)
      }

      let vek: Uint8Array
      try {
        vek = unwrapVek(res.recovery_wrapped_vek, res.recovery_wrap_nonce, rek)
      } catch {
        return { success: false, error: 'Incorrect recovery key. Decryption failed.' }
      }

      const cipherBytes = base64ToBytes(res.vault_ciphertext)
      const nonceBytes = base64ToBytes(res.vault_nonce)
      const plainBytes = xchacha20poly1305(vek, nonceBytes).decrypt(cipherBytes)
      const recovered = JSON.parse(new TextDecoder().decode(plainBytes)) as DeviceIdentity

      if (!recovered?.x25519?.privateKey || !recovered?.ed25519?.privateKey) {
        return { success: false, error: 'Corrupted vault payload: missing identity keys' }
      }

      // Mathematical public key derivation verification
      const xPub = bytesToBase64(x25519.getPublicKey(base64ToBytes(recovered.x25519.privateKey)))
      const edPub = bytesToBase64(ed25519.getPublicKey(base64ToBytes(recovered.ed25519.privateKey)))
      if (xPub !== recovered.x25519.publicKey || edPub !== recovered.ed25519.publicKey) {
        return { success: false, error: 'Corrupted vault payload: public key derivation mismatch' }
      }

      // Verify against registered public keys on server if present
      if (res.identity_public_key && res.identity_public_key !== recovered.x25519.publicKey) {
        return { success: false, error: 'Identity verification mismatch: public key does not match registered account identity' }
      }

      // Persist to local non-exportable WebCrypto store
      this.identity = recovered
      await keyStorage.saveIdentity(recovered)

      // Zero-Knowledge Enforcement: Ensure any legacy password_wrapped_vek on the server is permanently cleared
      if (res.password_wrapped_vek) {
        await this.client.post('/crypto/vault', {
          vault_ciphertext: res.vault_ciphertext,
          vault_nonce: res.vault_nonce,
          vault_version: 3,
          clear_password_wrap: true,
          password_wrapped_vek: '',
          password_wrap_nonce: '',
          recovery_wrapped_vek: res.recovery_wrapped_vek,
          recovery_wrap_nonce: res.recovery_wrap_nonce,
          recovery_salt: res.recovery_salt,
          identity_public_key: recovered.x25519.publicKey,
          identity_signing_key: recovered.ed25519.publicKey,
          signed_prekey_public: recovered.signedPrekey.publicKey,
          signed_prekey_sig: recovered.signedPrekey.signature,
        }).catch((e) => console.warn('Clear password wrap notice:', e))
      }

      return { success: true, identity: recovered }
    } catch (err) {
      console.error('recoverVaultWithRecoveryKey error:', err)
      return { success: false, error: err instanceof Error ? err.message : 'Recovery failed' }
    }
  }

  /**
   * Configures or rotates the user's dedicated Recovery Key for the V3 Zero-Knowledge vault.
   * Derives REK purely client-side from the raw 256-bit recovery key or client passphrase.
   * Encrypts the local identity keys with a 256-bit VEK and wraps the VEK with REK.
   * Permanently clears any password wrap on the server.
   */
  public async createOrUpdateRecoveryKey(
    rawRecoveryBytesOrPassphrase: Uint8Array | string | { rawBytes: Uint8Array },
    _accountPassword?: string
  ): Promise<{ success: boolean; formattedKey?: string; error?: string }> {
    void _accountPassword
    try {
      if (rawRecoveryBytesOrPassphrase && typeof rawRecoveryBytesOrPassphrase === 'object' && !(rawRecoveryBytesOrPassphrase instanceof Uint8Array) && 'rawBytes' in rawRecoveryBytesOrPassphrase) {
        rawRecoveryBytesOrPassphrase = (rawRecoveryBytesOrPassphrase as { rawBytes: Uint8Array }).rawBytes
      }

      let rek: Uint8Array
      let formattedKey: string | undefined
      let recSaltB64 = ''

      if (rawRecoveryBytesOrPassphrase instanceof Uint8Array) {
        rek = deriveRekFromRawKey(rawRecoveryBytesOrPassphrase)
        formattedKey = formatRecoveryKey(rawRecoveryBytesOrPassphrase)
      } else {
        const str = rawRecoveryBytesOrPassphrase.trim()
        try {
          const parsed = parseRecoveryKey(str)
          rek = deriveRekFromRawKey(parsed)
          formattedKey = formatRecoveryKey(parsed)
        } catch {
          const salt = crypto.getRandomValues(new Uint8Array(16))
          rek = deriveRekFromPassphrase(str, salt)
          recSaltB64 = bytesToBase64(salt)
          formattedKey = str
        }
      }

      // Ensure local identity is loaded
      const id = await this.ensureIdentityKeys()

      // Generate fresh random 256-bit VEK and 24-byte nonce
      const vek = crypto.getRandomValues(new Uint8Array(32))
      const v3Nonce = crypto.getRandomValues(new Uint8Array(24))
      const v3Cipher = xchacha20poly1305(vek, v3Nonce).encrypt(new TextEncoder().encode(JSON.stringify(id)))

      // Wrap VEK with REK
      const recWrapped = wrapVek(vek, rek)

      // Post Zero-Knowledge vault to server: clear any password wrap permanently!
      await this.client.post('/crypto/vault', {
        vault_ciphertext: bytesToBase64(v3Cipher),
        vault_nonce: bytesToBase64(v3Nonce),
        vault_version: 3,
        clear_password_wrap: true,
        password_wrapped_vek: '',
        password_wrap_nonce: '',
        recovery_wrapped_vek: recWrapped.wrappedVek,
        recovery_wrap_nonce: recWrapped.nonce,
        recovery_salt: recSaltB64 || undefined,
        identity_public_key: id.x25519.publicKey,
        identity_signing_key: id.ed25519.publicKey,
        signed_prekey_public: id.signedPrekey.publicKey,
        signed_prekey_sig: id.signedPrekey.signature,
      })

      return { success: true, formattedKey }
    } catch (e) {
      return { success: false, error: e instanceof Error ? e.message : 'Failed to update recovery key' }
    }
  }

  /**
   * Account password update notification.
   * In the Zero-Knowledge decoupled architecture, the vault is encrypted solely with
   * the client-only Recovery Key (REK). Changing the account password only changes
   * the authentication credential on the backend and does not touch or invalidate the vault.
   * If any legacy password-wrapped VEK existed on the server, it is permanently cleared.
   */
  public async updateVaultPassword(newPassword: string, oldPassword?: string): Promise<boolean> {
    void oldPassword
    if (!newPassword) return false
    try {
      const res = await this.client.get<ServerKeyVaultResponse>('/crypto/vault').catch(() => null)
      if (res?.has_vault && (res.password_wrapped_vek || res.vault_version !== 3)) {
        await this.client.post('/crypto/vault', {
          vault_ciphertext: res.vault_ciphertext,
          vault_nonce: res.vault_nonce,
          vault_version: 3,
          clear_password_wrap: true,
          password_wrapped_vek: '',
          password_wrap_nonce: '',
          recovery_wrapped_vek: res.recovery_wrapped_vek,
          recovery_wrap_nonce: res.recovery_wrap_nonce,
          recovery_salt: res.recovery_salt,
        }).catch(() => {})
      }
      return true
    } catch (e) {
      console.warn('updateVaultPassword notice:', e)
      return true
    }
  }

  /**
   * Generates and publishes the user's prekey bundle to the backend.
   */
  public async publishPrekeyBundle(): Promise<void> {
    const id = await this.ensureIdentityKeys()

    const otpkPubs: string[] = []
    const uid = this.getCurrentUserId()
    await keyStorage.mutateOtpkStore(uid || undefined, (otpkStore) => {
      for (let i = 0; i < 10; i++) {
        const otpkPrivBytes = crypto.getRandomValues(new Uint8Array(32))
        const otpkPubBytes = x25519.getPublicKey(otpkPrivBytes)
        const pubB64 = bytesToBase64(otpkPubBytes)
        const privB64 = bytesToBase64(otpkPrivBytes)
        otpkPubs.push(pubB64)
        otpkStore[pubB64] = privB64
      }
    })

    // Publish verified bundle to backend
    await this.client.post('/crypto/prekeys', {
      identity_public_key: id.x25519.publicKey,
      identity_signing_key: id.ed25519.publicKey,
      signed_prekey_public: id.signedPrekey.publicKey,
      signed_prekey_sig: id.signedPrekey.signature,
      one_time_prekeys: otpkPubs,
    })
  }

  /**
   * Cryptographically validates a recipient's prekey bundle with fail-closed invariants:
   * - Missing identity_signing_key causes immediate failure (fail-closed)
   * - Missing signature or prekey public causes immediate failure
   * - Invalid base64 causes failure
   * - Non-32-byte keys or non-64-byte signature causes failure
   * - Invalid or forged Ed25519 signature causes failure
   */
  public verifyPrekeyBundle(bundle: PrekeyBundleResponse, recipientUserId: string): void {
    if (!bundle) {
      throw new Error(`Invalid prekey bundle: bundle is null or undefined for ${recipientUserId}`)
    }
    if (!bundle.identity_public_key) {
      throw new Error(`Prekey bundle missing required identity_public_key (fail-closed) for ${recipientUserId}`)
    }
    if (!bundle.identity_signing_key) {
      throw new Error(`missing signing key must be rejected (fail-closed): recipient ${recipientUserId} has no identity_signing_key`)
    }
    if (!bundle.signed_prekey_public) {
      throw new Error(`Prekey bundle missing required signed_prekey_public (fail-closed) for ${recipientUserId}`)
    }
    if (!bundle.signed_prekey_sig) {
      throw new Error(`Prekey bundle missing required signed_prekey_sig (fail-closed) for ${recipientUserId}`)
    }

    let idPubBytes: Uint8Array
    let signingKeyBytes: Uint8Array
    let spkBytes: Uint8Array
    let sigBytes: Uint8Array

    try {
      idPubBytes = base64ToBytes(bundle.identity_public_key)
      signingKeyBytes = base64ToBytes(bundle.identity_signing_key)
      spkBytes = base64ToBytes(bundle.signed_prekey_public)
      sigBytes = base64ToBytes(bundle.signed_prekey_sig)
    } catch (err) {
      throw new Error(`Invalid base64 in prekey bundle for ${recipientUserId}: ${err instanceof Error ? err.message : 'decode error'}`, { cause: err })
    }

    if (idPubBytes.length !== 32) {
      throw new Error(`identity_public_key must be exactly 32 bytes, got ${idPubBytes.length}`)
    }
    if (signingKeyBytes.length !== 32) {
      throw new Error(`identity_signing_key must be exactly 32 bytes, got ${signingKeyBytes.length}`)
    }
    if (spkBytes.length !== 32) {
      throw new Error(`signed_prekey_public must be exactly 32 bytes, got ${spkBytes.length}`)
    }
    if (sigBytes.length !== 64) {
      throw new Error(`signed_prekey_sig must be exactly 64 bytes, got ${sigBytes.length}`)
    }

    if (bundle.one_time_prekey) {
      let otpkBytes: Uint8Array
      try {
        otpkBytes = base64ToBytes(bundle.one_time_prekey)
      } catch (err) {
        throw new Error(`Invalid base64 in one_time_prekey for ${recipientUserId}: ${err instanceof Error ? err.message : 'decode error'}`, { cause: err })
      }
      if (otpkBytes.length !== 32) {
        throw new Error(`one_time_prekey must be exactly 32 bytes, got ${otpkBytes.length}`)
      }
    }

    try {
      const isValid = ed25519.verify(sigBytes, spkBytes, signingKeyBytes)
      if (!isValid) {
        throw new Error('Prekey signature verification failed: signature is invalid or forged')
      }
    } catch (err) {
      throw new Error(
        `Cryptographic authentication failed for recipient ${recipientUserId}: ${err instanceof Error ? err.message : 'untrusted key bundle'}`,
        { cause: err }
      )
    }
  }

  /**
   * Fetches, cryptographically authenticates, and TOFU-pins a recipient's prekey bundle.
   * Throws if signature is invalid or if pinned key changed without explicit user acceptance.
   * When peek is true, fetches public key material without consuming a One-Time Prekey.
   */
  public async getAuthenticatedPrekeyBundle(
    recipientUserId: string,
    options?: { peek?: boolean; consume?: boolean }
  ): Promise<PrekeyBundleResponse> {
    const now = Date.now()
    const cached = this.prekeyCache.get(recipientUserId)
    let bundle: PrekeyBundleResponse

    if (!options?.consume && cached && cached.expiresAt > now) {
      bundle = cached.bundle
    } else {
      try {
        bundle = options?.consume
          ? await this.client.post<PrekeyBundleResponse>(`/crypto/prekeys/${recipientUserId}/claim`, {})
          : await this.client.get<PrekeyBundleResponse>(`/crypto/prekeys/${recipientUserId}`)
      } catch (err: unknown) {
        if (err && typeof err === 'object' && 'status' in err && (err as { status: number }).status === 404) {
          throw new E2EEDecryptionError('key_unavailable', 'Recipient has not published encryption keys yet. Cannot establish secure E2EE channel.')
        }
        throw err
      }
    }

    // 1. Fail-closed signature & encoding validation
    this.verifyPrekeyBundle(bundle, recipientUserId)

    // 2. Trust-On-First-Use (TOFU) Identity Pinning Check
    // Verifies that recipient's identity keys have not changed since first contact
    await tofuPinStore.verifyOrPin(recipientUserId, bundle.identity_public_key, bundle.identity_signing_key!)

    this.prekeyCache.set(recipientUserId, {
      bundle,
      expiresAt: now + 5 * 60 * 1000,
    })

    return bundle
  }

  /**
   * Encrypts a message for a recipient using Authenticated Multi-ECDH + HKDF + XChaCha20-Poly1305.
   * Version 3 Protocol:
   *   - Binds AEAD Associated Authenticated Data (AAD): protocol version, conversationId, senderId, recipientId
   *   - Signs the message envelope with sender's Ed25519 identity signing key
   */
  public async encryptForRecipient(
    recipientUserId: string,
    plaintext: string,
    options?: { conversationId?: string }
  ): Promise<EncryptedPayload> {
    const id = await this.ensureIdentityKeys()

    // Auto-resolve currentUserId if empty to prevent missing envelope sender ID
    if (!this.currentUserId) {
      try {
        const storedUid = typeof window !== 'undefined' ? localStorage.getItem('veza_user_id') : null
        if (storedUid) {
          this.currentUserId = storedUid
        } else {
          const me = await this.client.get<{ id: string }>('/users/me').catch(() => this.client.get<{ id: string }>('/auth/me'))
          if (me?.id) {
            this.currentUserId = me.id
            if (typeof window !== 'undefined') localStorage.setItem('veza_user_id', me.id)
          }
        }
      } catch {
        // non-blocking fallback
      }
    }

    const bundle = await this.getAuthenticatedPrekeyBundle(recipientUserId)

    const recipientSpkBytes = base64ToBytes(bundle.signed_prekey_public)
    const recipientIdPubBytes = base64ToBytes(bundle.identity_public_key)
    const senderIdPubBytes = base64ToBytes(id.x25519.publicKey)
    const senderSigningPrivBytes = base64ToBytes(id.ed25519.privateKey)

    // 1. Ephemeral X25519 keypair
    const ephemeralPriv = crypto.getRandomValues(new Uint8Array(32))
    const ephemeralPub = x25519.getPublicKey(ephemeralPriv)

    // 2. Nonces & Content key
    const nonce = crypto.getRandomValues(new Uint8Array(24))
    const contentKey = crypto.getRandomValues(new Uint8Array(32))
    const contentNonce = crypto.getRandomValues(new Uint8Array(24))

    // 3. Construct Authenticated Associated Data (AAD)
    const conversationId = options?.conversationId || ''
    const senderUserId = this.currentUserId || ''
    const aadObj = {
      v: 3,
      cid: conversationId,
      sid: senderUserId,
      rid: recipientUserId,
    }
    const aadBytes = new TextEncoder().encode(JSON.stringify(aadObj))

    // 4. Encrypt payload content with symmetric content key + AAD
    const plaintextBytes = new TextEncoder().encode(plaintext)
    const contentCipher = xchacha20poly1305(contentKey, contentNonce, aadBytes)
    const encryptedContent = contentCipher.encrypt(plaintextBytes)
    const cB64 = bytesToBase64(encryptedContent)

    // Persist content key immediately to both in-memory cache and IndexedDB under this user's namespace if authenticated
    const currentUid = this.getCurrentUserId()
    if (currentUid) {
      contentKeyMemoryCache.set(`${currentUid}:${cB64}`, contentKey)
      try {
        await keyStorage.saveContentKey(cB64, contentKey, currentUid)
      } catch (err) {
        console.warn('Could not persist encrypted content key at rest:', err instanceof Error ? err.message : 'storage error')
      }
    }

    // 5. Derive Recipient Key via Multi-ECDH (Signed Prekey + Identity Key) + HKDF
    const dh1 = x25519.getSharedSecret(ephemeralPriv, recipientSpkBytes)
    const dh2 = x25519.getSharedSecret(ephemeralPriv, recipientIdPubBytes)

    // Robust 64-byte IKM (DH1 + DH2) guarantees deterministic multi-device and reload decryption
    const ikmCombined = new Uint8Array(32 * 2)
    ikmCombined.set(dh1, 0)
    ikmCombined.set(dh2, 32)

    const recipientDerivedKey = await hkdfDerive(
      ikmCombined,
      nonce,
      new TextEncoder().encode('VEZA-v2-E2EE-RECIPIENT-ENVELOPE')
    )

    // Wrap contentKey for Recipient (Bob) -> kb
    const encKeyBob = xchacha20poly1305(recipientDerivedKey, nonce).encrypt(contentKey)

    // 6. Derive Sender Key for History Decryption (Alice) -> ka
    const dhSender = x25519.getSharedSecret(ephemeralPriv, senderIdPubBytes)
    const senderDerivedKey = await hkdfDerive(
      dhSender,
      nonce,
      new TextEncoder().encode('VEZA-v2-E2EE-SENDER-ENVELOPE')
    )
    const encKeyAlice = xchacha20poly1305(senderDerivedKey, nonce).encrypt(contentKey)

    // 7. Generate Sender Digital Signature over ciphertext and metadata
    const sigPayload = new Uint8Array(encryptedContent.length + aadBytes.length + nonce.length + contentNonce.length)
    let offset = 0
    sigPayload.set(encryptedContent, offset); offset += encryptedContent.length
    sigPayload.set(aadBytes, offset); offset += aadBytes.length
    sigPayload.set(nonce, offset); offset += nonce.length
    sigPayload.set(contentNonce, offset)

    const senderSigBytes = ed25519.sign(sigPayload, senderSigningPrivBytes)
    const sigB64 = bytesToBase64(senderSigBytes)

    // 8. Assemble version 3 structured envelope
    const envelopeJson = JSON.stringify({
      v: 3,
      c: cB64,
      kb: bytesToBase64(encKeyBob),
      ka: bytesToBase64(encKeyAlice),
      cn: bytesToBase64(contentNonce),
      spk: bundle.signed_prekey_public,
      cid: conversationId,
      sid: senderUserId,
      sig: sigB64,
      aad: bytesToBase64(aadBytes),
    })

    // Invalidate prekey cache for this recipient if an OTPK was consumed, preventing OTPK reuse
    if (bundle.one_time_prekey) {
      this.prekeyCache.delete(recipientUserId)
    }

    return {
      is_encrypted: true,
      ciphertext: bytesToBase64(new TextEncoder().encode(envelopeJson)),
      ephemeral_key: bytesToBase64(ephemeralPub),
      nonce: bytesToBase64(nonce),
    }
  }

  private senderSigningKeyCache = new Map<string, string>()

  /**
   * Resolves the Ed25519 signing public key for a sender:
   * - If sender is local user, returns local Ed25519 public key.
   * - If sender is contact, returns pinned TOFU key or fetches & verifies prekey bundle without consuming OTPK.
   */
  public async resolveSenderSigningKey(senderUserId: string): Promise<string> {
    if (!senderUserId) {
      throw new E2EEDecryptionError('key_unavailable', 'Cannot resolve signing key: senderUserId is empty')
    }
    const cached = this.senderSigningKeyCache.get(senderUserId)
    if (cached) return cached

    const id = await this.ensureIdentityKeys()
    if (this.currentUserId && senderUserId === this.currentUserId) {
      this.senderSigningKeyCache.set(senderUserId, id.ed25519.publicKey)
      return id.ed25519.publicKey
    }

    const pin = await tofuPinStore.getPin(senderUserId)
    if (pin?.identitySigningKey) {
      this.senderSigningKeyCache.set(senderUserId, pin.identitySigningKey)
      return pin.identitySigningKey
    }

    const bundle = await this.getAuthenticatedPrekeyBundle(senderUserId, { peek: true })
    if (!bundle?.identity_signing_key) {
      throw new E2EEDecryptionError('key_unavailable', `Sender ${senderUserId} prekey bundle missing identity_signing_key`)
    }
    this.senderSigningKeyCache.set(senderUserId, bundle.identity_signing_key)
    return bundle.identity_signing_key
  }

  /**
   * Decrypts an incoming message or historical message.
   * Authenticates sender signature, verifies AAD, and evaluates recipient/sender key slots.
   */
  public async decryptMessage(
    ephemeralKeyBase64: string,
    nonceBase64: string,
    ciphertextBase64: string,
    options?: {
      expectedConversationId?: string
      expectedSenderId?: string
      senderSigningKey?: string
      requireV3Auth?: boolean
      throwOnError?: boolean
    }
  ): Promise<string> {
    const currentUid = this.getCurrentUserId()
    const contextCacheKey = currentUid
      ? `${currentUid}:${options?.expectedConversationId || ''}:${options?.expectedSenderId || ''}:${ephemeralKeyBase64}:${nonceBase64}:${ciphertextBase64}`
      : null
    if (contextCacheKey && plaintextMemoryCache.has(contextCacheKey)) {
      return plaintextMemoryCache.get(contextCacheKey)!
    }

    try {
      const id = await this.ensureIdentityKeys()
      const myIdPrivBytes = base64ToBytes(id.x25519.privateKey)
      const mySpkPrivBytes = base64ToBytes(id.signedPrekey.privateKey)
      const senderEphemeralPubBytes = base64ToBytes(ephemeralKeyBase64)
      const nonce = base64ToBytes(nonceBase64)
      const rawCiphertextBytes = base64ToBytes(ciphertextBase64)

      // Parse JSON envelope
      let envelope: {
        v?: number
        c: string
        kb: string
        ka: string
        cn: string
        spk?: string
        otpk?: string
        cid?: string
        sid?: string
        sig?: string
        aad?: string
      } | null = null

      try {
        const decodedString = new TextDecoder().decode(rawCiphertextBytes)
        if (decodedString.startsWith('{') && decodedString.includes('"kb"') && decodedString.includes('"c"')) {
          envelope = JSON.parse(decodedString)
        }
      } catch {
        // Not a JSON envelope
      }

      if (envelope && envelope.c && envelope.kb && envelope.ka && envelope.cn) {
        const contentNonce = base64ToBytes(envelope.cn)
        const encContentBytes = base64ToBytes(envelope.c)

        // Strict v3 validation & authentication
        if (envelope.v === 3) {
          // 1. Cross-Conversation Replay Protection (v3)
          if (options?.expectedConversationId) {
            if (!envelope.cid) {
              throw new E2EEDecryptionError('auth_failed', `Cross-conversation ciphertext replay detected: envelope missing conversation ID (expected ${options.expectedConversationId})`)
            }
            if (envelope.cid.trim().toLowerCase() !== options.expectedConversationId.trim().toLowerCase()) {
              throw new E2EEDecryptionError('auth_failed', `Cross-conversation ciphertext replay detected: envelope cid ${envelope.cid} != expected ${options.expectedConversationId}`)
            }
          }

          // 2. Sender ID Binding Verification (v3) — mandatory on every v3 envelope
          if (!envelope.sid) {
            throw new E2EEDecryptionError('invalid_signature', 'Sender identity verification failed: missing sender ID on v3 envelope')
          }
          if (options?.expectedSenderId) {
            if (envelope.sid.trim().toLowerCase() !== options.expectedSenderId.trim().toLowerCase()) {
              throw new E2EEDecryptionError('invalid_signature', `Sender identity mismatch: envelope sid ${envelope.sid} != expected ${options.expectedSenderId}`)
            }
          }

          // 3. Sender Digital Signature & AAD Verification (v3) — Mandatory, never skipped
          if (!envelope.sig) {
            throw new E2EEDecryptionError('invalid_signature', 'Sender identity verification failed: missing digital signature on v3 envelope')
          }
          if (!envelope.aad) {
            throw new E2EEDecryptionError('invalid_signature', 'Sender identity verification failed: missing AAD on v3 envelope')
          }
          let signingKey = options?.senderSigningKey
          if (!signingKey) {
            const sidToResolve = options?.expectedSenderId || envelope.sid
            if (sidToResolve) {
              try {
                signingKey = await this.resolveSenderSigningKey(sidToResolve)
              } catch {
                // Resolution failed
              }
            }
          }

          if (!signingKey) {
            throw new E2EEDecryptionError('key_unavailable', 'Sender identity verification failed: sender signing key is required for v3 envelope')
          }

          const aadBytes = base64ToBytes(envelope.aad)
          let aadObj: { v?: number; cid?: string; sid?: string; rid?: string }
          try {
            aadObj = JSON.parse(new TextDecoder().decode(aadBytes))
          } catch {
            throw new E2EEDecryptionError('auth_failed', 'AAD metadata binding mismatch: malformed AAD JSON')
          }

          if (aadObj.v !== 3) {
            throw new E2EEDecryptionError('unsupported_version', 'AAD metadata binding mismatch: expected version 3')
          }
          if (envelope.cid && aadObj.cid && envelope.cid.trim().toLowerCase() !== aadObj.cid.trim().toLowerCase()) {
            throw new E2EEDecryptionError('auth_failed', `AAD metadata binding mismatch: AAD cid ${aadObj.cid} != envelope cid ${envelope.cid}`)
          }
          if (envelope.sid && aadObj.sid && envelope.sid.trim().toLowerCase() !== aadObj.sid.trim().toLowerCase()) {
            throw new E2EEDecryptionError('invalid_signature', `AAD metadata binding mismatch: AAD sid ${aadObj.sid} != envelope sid ${envelope.sid}`)
          }
          if (options?.expectedSenderId) {
            if (!aadObj.sid) {
              throw new E2EEDecryptionError('invalid_signature', `AAD metadata binding mismatch: AAD missing sid (expected sender ${options.expectedSenderId})`)
            }
            if (options.expectedSenderId.trim().toLowerCase() !== aadObj.sid.trim().toLowerCase()) {
              throw new E2EEDecryptionError('invalid_signature', `AAD metadata binding mismatch: AAD sid ${aadObj.sid} != expected sender ${options.expectedSenderId}`)
            }
          }

          const senderSigningKeyBytes = base64ToBytes(signingKey)
          const senderSigBytes = base64ToBytes(envelope.sig)

          const sigPayload = new Uint8Array(encContentBytes.length + aadBytes.length + nonce.length + contentNonce.length)
          let offset = 0
          sigPayload.set(encContentBytes, offset); offset += encContentBytes.length
          sigPayload.set(aadBytes, offset); offset += aadBytes.length
          sigPayload.set(nonce, offset); offset += nonce.length
          sigPayload.set(contentNonce, offset)

          const sigPayloadHash = bytesToBase64(sha256(sigPayload))
          const sigCacheKey = `${envelope.sig}:${sigPayloadHash}:${signingKey}`
          let validSenderSig = verifiedSignatureCache.has(sigCacheKey)
          if (!validSenderSig) {
            validSenderSig = ed25519.verify(senderSigBytes, sigPayload, senderSigningKeyBytes)
            if (validSenderSig) {
              verifiedSignatureCache.add(sigCacheKey)
            }
          }

          if (!validSenderSig) {
            throw new E2EEDecryptionError('invalid_signature', 'Sender identity verification failed: invalid digital signature on message')
          }
        } else if (options?.requireV3Auth) {
          throw new E2EEDecryptionError('unsupported_version', 'Legacy message rejected: v3 authenticated encryption required')
        }

        let contentKey: Uint8Array | null = null
        const cacheSlotKey = currentUid ? `${currentUid}:${envelope.c}` : null

        // 1. Fast in-memory key cache for historical messages & re-renders (user-scoped)
        if (cacheSlotKey && contentKeyMemoryCache.has(cacheSlotKey)) {
          contentKey = contentKeyMemoryCache.get(cacheSlotKey)!
        }

        // 2. Persistent IndexedDB content key storage for this user
        if (!contentKey && envelope.c && currentUid) {
          contentKey = await keyStorage.loadContentKey(envelope.c, currentUid)
          if (contentKey && cacheSlotKey) {
            contentKeyMemoryCache.set(cacheSlotKey, contentKey)
          }
        }

        // 3. Try recipient slot (kb)
        if (!contentKey) {
          const dh1 = x25519.getSharedSecret(mySpkPrivBytes, senderEphemeralPubBytes)
          const dh2 = x25519.getSharedSecret(myIdPrivBytes, senderEphemeralPubBytes)

          // 3a. If message envelope has OTPK and we have the private key, try 3-DH unwrap
          if (envelope.otpk) {
            try {
              const otpkStore = await keyStorage.loadOtpkStore(currentUid || undefined)
              const otpkPrivB64 = otpkStore[envelope.otpk] || ''
              if (otpkPrivB64) {
                const dh3 = x25519.getSharedSecret(base64ToBytes(otpkPrivB64), senderEphemeralPubBytes)
                const ikm3 = new Uint8Array(32 * 3)
                ikm3.set(dh1, 0)
                ikm3.set(dh2, 32)
                ikm3.set(dh3, 64)
                const rKey3 = await hkdfDerive(
                  ikm3,
                  nonce,
                  new TextEncoder().encode('VEZA-v2-E2EE-RECIPIENT-ENVELOPE')
                )
                contentKey = xchacha20poly1305(rKey3, nonce).decrypt(base64ToBytes(envelope.kb))
              }
            } catch {
              // 3-DH unwrap failed, fall through to 2-DH
            }
          }

          // 3b. Standard 2-DH unwrap (DH1 + DH2) — robust across multi-device, reloads, and sessions
          if (!contentKey) {
            try {
              const ikm2 = new Uint8Array(32 * 2)
              ikm2.set(dh1, 0)
              ikm2.set(dh2, 32)
              const rKey2 = await hkdfDerive(
                ikm2,
                nonce,
                new TextEncoder().encode('VEZA-v2-E2EE-RECIPIENT-ENVELOPE')
              )
              contentKey = xchacha20poly1305(rKey2, nonce).decrypt(base64ToBytes(envelope.kb))
            } catch {
              // Recipient slot decrypt failed, will try sender slot
            }
          }

          if (contentKey && envelope.c) {
            if (cacheSlotKey) contentKeyMemoryCache.set(cacheSlotKey, contentKey)
            if (currentUid) {
              try {
                await keyStorage.saveContentKey(envelope.c, contentKey, currentUid)
              } catch (err) {
                console.warn('Could not persist encrypted content key at rest:', err instanceof Error ? err.message : 'storage error')
              }
            }
          }
        }

        // 4. Try sender slot (ka) if recipient slot failed
        if (!contentKey) {
          try {
            const dhSender = x25519.getSharedSecret(myIdPrivBytes, senderEphemeralPubBytes)
            const senderDerivedKey = await hkdfDerive(
              dhSender,
              nonce,
              new TextEncoder().encode('VEZA-v2-E2EE-SENDER-ENVELOPE')
            )
            contentKey = xchacha20poly1305(senderDerivedKey, nonce).decrypt(base64ToBytes(envelope.ka))
            if (contentKey && envelope.c) {
              if (cacheSlotKey) contentKeyMemoryCache.set(cacheSlotKey, contentKey)
              if (currentUid) {
                try {
                  await keyStorage.saveContentKey(envelope.c, contentKey, currentUid)
                } catch (err) {
                  console.warn('Could not persist encrypted content key at rest:', err instanceof Error ? err.message : 'storage error')
                }
              }
            }
          } catch {
            // Neither slot succeeded with v2/v3 derivation
          }
        }

        // 5. Fallback compatibility ONLY for legacy (v1/v2) envelopes, never for v3
        if (!contentKey && envelope.v !== 3) {
          try {
            const legacySecret = x25519.getSharedSecret(myIdPrivBytes, senderEphemeralPubBytes)
            const legacyKey = sha256(legacySecret)
            const unwrapCipher = xchacha20poly1305(legacyKey, nonce)
            try {
              contentKey = unwrapCipher.decrypt(base64ToBytes(envelope.kb))
            } catch {
              contentKey = unwrapCipher.decrypt(base64ToBytes(envelope.ka))
            }
            if (contentKey && envelope.c) {
              if (cacheSlotKey) contentKeyMemoryCache.set(cacheSlotKey, contentKey)
              if (currentUid) {
                try {
                  await keyStorage.saveContentKey(envelope.c, contentKey, currentUid)
                } catch (err) {
                  console.warn('Could not persist encrypted content key at rest:', err instanceof Error ? err.message : 'storage error')
                }
              }
            }
          } catch {
            // Legacy unwrap failed
          }
        }

        if (contentKey) {
          let decryptedBytes: Uint8Array

          if (envelope.v === 3 && envelope.aad) {
            const aadBytes = base64ToBytes(envelope.aad)
            const contentCipher = xchacha20poly1305(contentKey, contentNonce, aadBytes)
            decryptedBytes = contentCipher.decrypt(encContentBytes)
          } else {
            const contentCipher = xchacha20poly1305(contentKey, contentNonce)
            decryptedBytes = contentCipher.decrypt(encContentBytes)
          }

          const resultText = new TextDecoder().decode(decryptedBytes)
          if (contextCacheKey) {
            plaintextMemoryCache.set(contextCacheKey, resultText)
          }
          return resultText
        }

        throw new E2EEDecryptionError('auth_failed', 'E2EE decryption failed: invalid key slot or corrupted ciphertext')
      }

      if (options?.requireV3Auth) {
        throw new E2EEDecryptionError('unsupported_version', 'Legacy message rejected: v3 authenticated encryption required')
      }

      // Legacy direct single-key decrypt
      const legacySecret = x25519.getSharedSecret(myIdPrivBytes, senderEphemeralPubBytes)
      const legacyKey = sha256(legacySecret)
      const cipher = xchacha20poly1305(legacyKey, nonce)
      const decryptedBytes = cipher.decrypt(rawCiphertextBytes)
      const resultText = new TextDecoder().decode(decryptedBytes)
      if (contextCacheKey) {
        plaintextMemoryCache.set(contextCacheKey, resultText)
      }
      return resultText
    } catch (err) {
      if (options?.throwOnError) {
        throw err
      }
      console.warn('E2EE decryption warning:', err)
      return '[Encrypted message]'
    }
  }

  /**
   * Client-side attachment encryption with random content key.
   */
  public async encryptAttachment(file: File): Promise<{
    encryptedBlob: Blob
    keyBase64: string
    nonceBase64: string
  }> {
    const rawBuffer = await file.arrayBuffer()
    const rawBytes = new Uint8Array(rawBuffer)

    const key = crypto.getRandomValues(new Uint8Array(32))
    const nonce = crypto.getRandomValues(new Uint8Array(24))

    const cipher = xchacha20poly1305(key, nonce)
    const encryptedBytes = cipher.encrypt(rawBytes)

    const encryptedBlob = new Blob([toArrayBuffer(encryptedBytes)], { type: 'application/octet-stream' })

    return {
      encryptedBlob,
      keyBase64: bytesToBase64(key),
      nonceBase64: bytesToBase64(nonce),
    }
  }

  /**
   * Client-side attachment decryption.
   */
  public async decryptAttachment(
    encryptedBuffer: ArrayBuffer,
    keyBase64: string,
    nonceBase64: string,
    originalMime: string
  ): Promise<Blob> {
    const key = base64ToBytes(keyBase64)
    const nonce = base64ToBytes(nonceBase64)
    const encryptedBytes = new Uint8Array(encryptedBuffer)

    const cipher = xchacha20poly1305(key, nonce)
    const decryptedBytes = cipher.decrypt(encryptedBytes)

    return new Blob([toArrayBuffer(decryptedBytes)], { type: originalMime || 'application/octet-stream' })
  }

  /**
   * Computes deterministic 12-digit safety number fingerprint from public keys.
   */
  public async computeSafetyNumber(
    keyA: string,
    keyB: string,
    signA?: string,
    signB?: string
  ): Promise<string> {
    return tofuPinStore.calculateSafetyNumber(
      { userId: 'identity-a', identityPublicKey: keyA, identitySigningKey: signA || keyA },
      { userId: 'identity-b', identityPublicKey: keyB, identitySigningKey: signB || keyB }
    )
  }

  /**
   * Calculates a deterministic 12-digit Safety Number (Fingerprint) between two user identities.
   * Cryptographically binds both parties' X25519 identity keys AND Ed25519 signing keys.
   */
  public async getSafetyNumber(
    userIdA: string | { userId: string; identityPublicKey: string; identitySigningKey: string },
    idPubA?: string,
    userIdB?: string,
    idPubB?: string,
    signPubA?: string,
    signPubB?: string
  ): Promise<string> {
    if (typeof userIdA === 'object' && typeof idPubA === 'object') {
      const uA = userIdA as { userId: string; identityPublicKey: string; identitySigningKey: string }
      const uB = idPubA as unknown as { userId: string; identityPublicKey: string; identitySigningKey: string }
      return tofuPinStore.calculateSafetyNumber(uA, uB)
    }

    const uA = {
      userId: String(userIdA),
      identityPublicKey: idPubA || '',
      identitySigningKey: signPubA || idPubA || '',
    }
    const uB = {
      userId: String(userIdB || ''),
      identityPublicKey: idPubB || '',
      identitySigningKey: signPubB || idPubB || '',
    }

    return tofuPinStore.calculateSafetyNumber(uA, uB)
  }

  /**
   * Exports device encryption identity as a passphrase-encrypted backup string.
   */
  public async exportBackup(passphrase: string): Promise<string> {
    const uid = this.getCurrentUserId()
    return keyStorage.exportKeyBackup(passphrase, { userId: uid || undefined })
  }

  /**
   * Restores device encryption identity from a passphrase-encrypted backup string.
   */
  public async restoreBackup(backupString: string, passphrase: string): Promise<DeviceIdentity> {
    const uid = this.getCurrentUserId()
    const restored = await keyStorage.restoreKeyBackup(backupString, passphrase, uid || undefined)
    this.identity = restored
    return restored
  }

  /**
   * Replaces the identity on the backend with user password re-authentication.
   * Required when local keys are lost on a new device.
   */
  public async replaceIdentityWithPassword(password: string): Promise<void> {
    const id = await this.ensureIdentityKeys()

    const otpkPubs: string[] = []
    const uid = this.getCurrentUserId()
    await keyStorage.mutateOtpkStore(uid || undefined, (otpkStore) => {
      for (let i = 0; i < 10; i++) {
        const otpkPrivBytes = crypto.getRandomValues(new Uint8Array(32))
        const otpkPubBytes = x25519.getPublicKey(otpkPrivBytes)
        const pubB64 = bytesToBase64(otpkPubBytes)
        const privB64 = bytesToBase64(otpkPrivBytes)
        otpkPubs.push(pubB64)
        otpkStore[pubB64] = privB64
      }
    })

    await this.client.post('/crypto/identity/replace', {
      password,
      identity_public_key: id.x25519.publicKey,
      identity_signing_key: id.ed25519.publicKey,
      signed_prekey_public: id.signedPrekey.publicKey,
      signed_prekey_sig: id.signedPrekey.signature,
      one_time_prekeys: otpkPubs,
    })
  }
}

export const cryptoService = new CryptoService()
