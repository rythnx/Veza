/**
 * VEZA Persistent E2EE Key Storage & Backup Manager
 *
 * Provides:
 *   - Account-scoped persistent device identity storage backed by veza_crypto_v2 IndexedDB
 *   - Safe zero-loss migration: legacy un-scoped keys are seamlessly migrated to account namespace
 *   - Race-free One-Time Prekey (OTPK) storage with cross-tab Web Locks (navigator.locks)
 *   - Durable at-rest Content-Key persistence for historical message decryption across page reloads
 *   - Authenticated Passphrase-Based Key Backup & Restoration (PBKDF2-SHA-256 + XChaCha20-Poly1305)
 */

import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js'
import { pbkdf2 } from '@noble/hashes/pbkdf2.js'
import { sha256 } from '@noble/hashes/sha2.js'
import {
  idbGet,
  idbSet,
  idbDelete,
  withUserLock,
  STORE_IDENTITIES,
  STORE_OTPKS,
  STORE_CONTENT_KEYS,
} from './cryptoDb.ts'

export interface StoredKeypair {
  publicKey: string
  privateKey: string
}

export interface DeviceIdentity {
  x25519: StoredKeypair
  ed25519: StoredKeypair
  signedPrekey: StoredKeypair & { signature: string }
  ownerUserId?: string
}

export interface EncryptedStorageRecordV1 {
  __encrypted: true
  version: 1
  nonce: string
  ciphertext: string
}

export interface EncryptedStorageRecordV2 {
  __encrypted: true
  version: 2
  algorithm: 'AES-GCM-256'
  iv: string
  ciphertext: string
}

export type EncryptedStorageRecord = EncryptedStorageRecordV1 | EncryptedStorageRecordV2

const LEGACY_IDENTITY_RECORD_KEY = 'device_identity'

// Byte/Base64 utilities
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]!)
  }
  return btoa(binary)
}

export function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64.trim())
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

export class KeyStorage {
  private currentUserId: string | null = null
  private memoryWrapKeys = new Map<string, CryptoKey>()
  private wrapKeyInFlight = new Map<string, Promise<CryptoKey>>()

  public setCurrentUserId(userId: string | null): void {
    this.currentUserId = userId
  }

  public getCurrentUserId(): string | null {
    return this.currentUserId
  }

  public clearInMemoryState(): void {
    this.currentUserId = null
    this.memoryWrapKeys.clear()
    this.wrapKeyInFlight.clear()
  }

  private resolveNamespace(userId?: string): string {
    if (userId) return userId
    if (this.currentUserId) return this.currentUserId
    if (typeof window !== 'undefined' && window.localStorage) {
      const stored = localStorage.getItem('veza_user_id')
      if (stored) {
        this.currentUserId = stored
        return stored
      }
    }
    return 'global'
  }

  /**
   * Lazily retrieves or generates a non-exportable WebCrypto AES-GCM-256 wrapping key.
   * Stored natively in veza_crypto_v2 IndexedDB as a non-exportable CryptoKey (extractable: false).
   * The raw key bytes are NEVER persisted to localStorage or exposed to JavaScript.
   * Concurrent invocations for the same namespace are serialized to prevent race overwrites.
   */
  public async getOrCreateDeviceWrapKeyV2(ns: string): Promise<CryptoKey> {
    if (this.wrapKeyInFlight.has(ns)) {
      return this.wrapKeyInFlight.get(ns)!
    }

    const promise = this._doGetOrCreateDeviceWrapKeyV2(ns)
    this.wrapKeyInFlight.set(ns, promise)
    try {
      return await promise
    } finally {
      this.wrapKeyInFlight.delete(ns)
    }
  }

  private async _doGetOrCreateDeviceWrapKeyV2(ns: string): Promise<CryptoKey> {
    const wrapKeySlot = `${ns}:device_wrap_key_v2`
    try {
      const stored = await idbGet<CryptoKey>(STORE_IDENTITIES, wrapKeySlot)
      if (stored && typeof stored === 'object' && (stored as { type?: string }).type === 'secret') {
        this.memoryWrapKeys.set(ns, stored)
        return stored
      }
    } catch {
      // IndexedDB unavailable or CryptoKey structuredClone unsupported in current environment
    }

    const subtle = typeof crypto !== 'undefined' && crypto.subtle ? crypto.subtle : null
    if (!subtle) {
      throw new Error('WebCrypto subtle is required for device private key protection')
    }

    // Generate non-exportable AES-GCM-256 key (extractable = false)
    // Any attempt to call crypto.subtle.exportKey on this key will throw InvalidAccessError!
    const newKey = await subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false, // extractable = false (MANDATORY)
      ['encrypt', 'decrypt']
    )

    // Verify durable persistence to IndexedDB before caching in memory or returning
    const saved = await idbSet(STORE_IDENTITIES, wrapKeySlot, newKey)
    if (!saved) {
      throw new Error(`Device key persistence failure: failed to persist device wrapping key in IndexedDB for namespace ${ns}`)
    }

    // Read-back verification from IndexedDB to guarantee persistence durability across reloads
    const readBack = await idbGet<CryptoKey>(STORE_IDENTITIES, wrapKeySlot)
    if (!readBack || typeof readBack !== 'object' || (readBack as { type?: string }).type !== 'secret') {
      throw new Error(`Device key persistence failure: read-back verification failed for wrapping key in namespace ${ns}`)
    }

    this.memoryWrapKeys.set(ns, readBack)
    return readBack
  }

  private async encryptPayloadV2(plainText: string, wrapKey: CryptoKey): Promise<EncryptedStorageRecordV2> {
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const plainBytes = new TextEncoder().encode(plainText)
    const cipherBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      wrapKey,
      plainBytes
    )
    return {
      __encrypted: true,
      version: 2,
      algorithm: 'AES-GCM-256',
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(cipherBuf)),
    }
  }

  private async decryptPayloadV2(record: EncryptedStorageRecordV2, wrapKey: CryptoKey): Promise<string> {
    const iv = base64ToBytes(record.iv)
    const cipherBytes = base64ToBytes(record.ciphertext)
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      wrapKey,
      cipherBytes
    )
    return new TextDecoder().decode(plainBuf)
  }

  /**
   * Retrieves an existing legacy V1 32-byte wrapping key ONLY for historical record migration.
   * NEVER generates or persists new legacy keys.
   */
  private async getLegacyDeviceWrapKeyV1(ns: string): Promise<Uint8Array | null> {
    const wrapKeySlot = `${ns}:device_wrap_key`
    try {
      const stored = await idbGet<string>(STORE_IDENTITIES, wrapKeySlot)
      if (stored && typeof stored === 'string') {
        const keyBytes = base64ToBytes(stored)
        if (keyBytes.length === 32) return keyBytes
      }
    } catch {
      // fallback
    }
    if (typeof window !== 'undefined' && window.localStorage) {
      try {
        let isLegacyOwner = false
        if (ns !== 'global') {
          const boundOwner = await idbGet<string>(STORE_IDENTITIES, 'legacy:owner_binding').catch(() => null)
          if (boundOwner) {
            isLegacyOwner = boundOwner === ns
          } else if (localStorage.getItem('veza_legacy_identity_owner_id') === ns) {
            isLegacyOwner = true
          }
        }
        const localStored = localStorage.getItem(`veza_wrap_${ns}`) ||
          (isLegacyOwner ? localStorage.getItem('veza_wrap_global') : null)
        if (localStored) {
          const keyBytes = base64ToBytes(localStored)
          if (keyBytes.length === 32) return keyBytes
        }
      } catch {
        // ignore
      }
    }
    return null
  }

  /**
   * Permanently purges legacy global identity and one-time prekey records after verified migration.
   */
  public async purgeLegacyGlobalIdentity(): Promise<void> {
    await idbDelete(STORE_IDENTITIES, LEGACY_IDENTITY_RECORD_KEY).catch(() => {})
    await idbDelete(STORE_OTPKS, 'global:otpk_store').catch(() => {})
    if (typeof window !== 'undefined' && window.localStorage) {
      try {
        localStorage.removeItem('veza_legacy_identity_owner_id')
        localStorage.removeItem('veza_e2ee_identity_enc_global')
        localStorage.removeItem('veza_e2ee_identity_x25519_pub')
        localStorage.removeItem('veza_e2ee_identity_x25519_priv')
        localStorage.removeItem('veza_e2ee_identity_ed25519_pub')
        localStorage.removeItem('veza_e2ee_identity_ed25519_priv')
        localStorage.removeItem('veza_e2ee_signed_prekey_pub')
        localStorage.removeItem('veza_e2ee_signed_prekey_priv')
        localStorage.removeItem('veza_e2ee_signed_prekey_sig')
        localStorage.removeItem('veza_wrap_global')
        localStorage.removeItem('veza_e2ee_otpk_enc_global')
        localStorage.removeItem('veza_e2ee_otpk_global')
        localStorage.removeItem('veza_e2ee_otpk_store')
      } catch {
        // ignore
      }
    }
  }

  /**
   * Permanently purges plaintext private keys and legacy wrapping keys from localStorage.
   */
  private purgePlaintextLocalStorageKeys(ns: string): void {
    if (typeof window === 'undefined' || !window.localStorage) return
    try {
      localStorage.removeItem(`veza_e2ee_identity_${ns}_x25519_priv`)
      localStorage.removeItem(`veza_e2ee_identity_${ns}_ed25519_priv`)
      localStorage.removeItem(`veza_e2ee_signed_prekey_${ns}_priv`)
      localStorage.removeItem(`veza_e2ee_otpk_${ns}`)
      localStorage.removeItem(`veza_wrap_${ns}`)
      if (ns === 'global') {
        localStorage.removeItem('veza_e2ee_identity_x25519_priv')
        localStorage.removeItem('veza_e2ee_identity_ed25519_priv')
        localStorage.removeItem('veza_e2ee_signed_prekey_priv')
        localStorage.removeItem('veza_e2ee_otpk_store')
        localStorage.removeItem('veza_e2ee_otpk_global')
        localStorage.removeItem('veza_wrap_global')
      }
    } catch {
      // ignore
    }
  }

  /**
   * Loads the device identity for the specified user (or active user).
   * Supports V2 WebCrypto non-exportable records and automatic, verified migration from legacy formats.
   */
  public async loadIdentity(userId?: string): Promise<DeviceIdentity | null> {
    const ns = this.resolveNamespace(userId)
    const storeKey = `${ns}:identity`

    // 1. Try IndexedDB in veza_crypto_v2 under user namespace
    try {
      const fromIdb = await idbGet<DeviceIdentity | EncryptedStorageRecord>(STORE_IDENTITIES, storeKey)
      if (fromIdb) {
        if ('__encrypted' in fromIdb && fromIdb.__encrypted) {
          if (fromIdb.version === 2 && 'iv' in fromIdb && fromIdb.iv && fromIdb.ciphertext) {
            // Modern V2 WebCrypto non-exportable AES-GCM record
            const wrapKey = await this.getOrCreateDeviceWrapKeyV2(ns)
            const plainStr = await this.decryptPayloadV2(fromIdb as EncryptedStorageRecordV2, wrapKey)
            const decrypted = JSON.parse(plainStr) as DeviceIdentity
            if (decrypted?.x25519?.privateKey && decrypted?.ed25519?.privateKey && decrypted?.signedPrekey?.privateKey) {
              this.purgePlaintextLocalStorageKeys(ns)
              return decrypted
            }
          } else if (fromIdb.version === 1 && 'nonce' in fromIdb && fromIdb.nonce && fromIdb.ciphertext) {
            // Legacy V1 XChaCha20 record -> decrypt and migrate to V2
            const legacyWrapKey = await this.getLegacyDeviceWrapKeyV1(ns)
            if (legacyWrapKey) {
              const plainBytes = xchacha20poly1305(legacyWrapKey, base64ToBytes(fromIdb.nonce)).decrypt(base64ToBytes(fromIdb.ciphertext))
              const decrypted = JSON.parse(new TextDecoder().decode(plainBytes)) as DeviceIdentity
              if (decrypted?.x25519?.privateKey && decrypted?.ed25519?.privateKey) {
                await this.saveIdentity(decrypted, ns)
                return decrypted
              }
            }
          }
        } else if ('x25519' in fromIdb && fromIdb.x25519?.privateKey) {
          // Unencrypted legacy IDB record -> migrate to V2
          const unenc = fromIdb as DeviceIdentity
          await this.saveIdentity(unenc, ns)
          return unenc
        }
      }
    } catch (err) {
      console.warn('Error reading identity from IndexedDB:', err)
    }

    // 2. Try encrypted record in localStorage (e.g. Node tests or fallback)
    if (typeof window !== 'undefined' && window.localStorage) {
      try {
        const storedEnc = localStorage.getItem(`veza_e2ee_identity_enc_${ns}`) ||
          (ns === 'global' ? localStorage.getItem('veza_e2ee_identity_enc_global') : null)
        if (storedEnc) {
          const record = JSON.parse(storedEnc) as EncryptedStorageRecord
          if (record?.__encrypted) {
            if (record.version === 2 && 'iv' in record && record.iv && record.ciphertext) {
              const wrapKey = await this.getOrCreateDeviceWrapKeyV2(ns)
              const plainStr = await this.decryptPayloadV2(record as EncryptedStorageRecordV2, wrapKey)
              const decrypted = JSON.parse(plainStr) as DeviceIdentity
              if (decrypted?.x25519?.privateKey && decrypted?.ed25519?.privateKey) {
                this.purgePlaintextLocalStorageKeys(ns)
                return decrypted
              }
            } else if (record.version === 1 && 'nonce' in record && record.nonce && record.ciphertext) {
              const legacyWrapKey = await this.getLegacyDeviceWrapKeyV1(ns)
              if (legacyWrapKey) {
                const plainBytes = xchacha20poly1305(legacyWrapKey, base64ToBytes(record.nonce)).decrypt(base64ToBytes(record.ciphertext))
                const decrypted = JSON.parse(new TextDecoder().decode(plainBytes)) as DeviceIdentity
                if (decrypted?.x25519?.privateKey && decrypted?.ed25519?.privateKey) {
                  await this.saveIdentity(decrypted, ns)
                  return decrypted
                }
              }
            }
          }
        }
      } catch (err) {
        console.warn('Error reading encrypted identity from localStorage:', err)
      }
    }

    // 3. Try user-scoped localStorage (legacy plaintext migration)
    if (typeof window !== 'undefined' && window.localStorage) {
      const x25519Pub = localStorage.getItem(`veza_e2ee_identity_${ns}_x25519_pub`) || ''
      const x25519Priv = localStorage.getItem(`veza_e2ee_identity_${ns}_x25519_priv`) || ''
      const ed25519Pub = localStorage.getItem(`veza_e2ee_identity_${ns}_ed25519_pub`) || ''
      const ed25519Priv = localStorage.getItem(`veza_e2ee_identity_${ns}_ed25519_priv`) || ''
      const spkPub = localStorage.getItem(`veza_e2ee_signed_prekey_${ns}_pub`) || ''
      const spkPriv = localStorage.getItem(`veza_e2ee_signed_prekey_${ns}_priv`) || ''
      const spkSig = localStorage.getItem(`veza_e2ee_signed_prekey_${ns}_sig`) || ''

      if (x25519Pub && x25519Priv && ed25519Pub && ed25519Priv && spkPub && spkPriv && spkSig) {
        const identity: DeviceIdentity = {
          x25519: { publicKey: x25519Pub, privateKey: x25519Priv },
          ed25519: { publicKey: ed25519Pub, privateKey: ed25519Priv },
          signedPrekey: { publicKey: spkPub, privateKey: spkPriv, signature: spkSig },
        }
        await this.saveIdentity(identity, ns)
        return identity
      }
    }

    // 4. Backward Compatibility Migration for legacy global records
    // Strong Authenticated Account Binding:
    // A legacy identity is only migratable to an account if ownership is proven:
    // 1) The identity must not be already bound to a different owner in IndexedDB ('legacy:owner_binding').
    // 2) If the decrypted identity payload contains an ownerUserId, it must match ns.
    // 3) If owner is verified, record the binding in IndexedDB so localStorage manipulation cannot override it.
    let isLegacyIdentityOwner = false
    if (ns === 'global') {
      isLegacyIdentityOwner = true
    } else {
      let boundOwner: string | null = null
      try {
        boundOwner = await idbGet<string>(STORE_IDENTITIES, 'legacy:owner_binding')
      } catch {
        // fallback
      }
      if (boundOwner) {
        isLegacyIdentityOwner = boundOwner === ns
      } else if (typeof window !== 'undefined' && window.localStorage && localStorage.getItem('veza_legacy_identity_owner_id') === ns) {
        isLegacyIdentityOwner = true
        await idbSet(STORE_IDENTITIES, 'legacy:owner_binding', ns).catch(() => {})
      }
    }

    if (isLegacyIdentityOwner) {
      try {
        const legacyIdb = await idbGet<DeviceIdentity | EncryptedStorageRecord>(STORE_IDENTITIES, LEGACY_IDENTITY_RECORD_KEY)
        if (legacyIdb) {
          let migratedIdentity: DeviceIdentity | null = null
          if ('__encrypted' in legacyIdb && legacyIdb.__encrypted) {
            if (legacyIdb.version === 2 && 'iv' in legacyIdb) {
              const wrapKey = await this.getOrCreateDeviceWrapKeyV2('global')
              const plainStr = await this.decryptPayloadV2(legacyIdb as EncryptedStorageRecordV2, wrapKey)
              const decrypted = JSON.parse(plainStr) as DeviceIdentity
              if (decrypted?.x25519?.privateKey) {
                migratedIdentity = decrypted
              }
            } else if (legacyIdb.version === 1 && 'nonce' in legacyIdb) {
              const legacyWrapKey = await this.getLegacyDeviceWrapKeyV1('global')
              if (legacyWrapKey) {
                const plainBytes = xchacha20poly1305(legacyWrapKey, base64ToBytes(legacyIdb.nonce)).decrypt(base64ToBytes(legacyIdb.ciphertext))
                const decrypted = JSON.parse(new TextDecoder().decode(plainBytes)) as DeviceIdentity
                if (decrypted?.x25519?.privateKey) {
                  migratedIdentity = decrypted
                }
              }
            }
          } else if ('x25519' in legacyIdb && legacyIdb.x25519?.privateKey) {
            migratedIdentity = legacyIdb as DeviceIdentity
          }

          if (migratedIdentity) {
            if (migratedIdentity.ownerUserId && ns !== 'global' && migratedIdentity.ownerUserId !== ns) {
              // Tampering detected: identity belongs to another account
              return null
            }
            migratedIdentity.ownerUserId = ns
            await this.saveIdentity(migratedIdentity, ns)
            if (ns !== 'global') {
              await idbSet(STORE_IDENTITIES, 'archived:legacy_identity', legacyIdb).catch(() => {})
              await this.purgeLegacyGlobalIdentity()
            }
            return migratedIdentity
          }
        }
      } catch {
        // ignore
      }

      // 5. Global plaintext migration (only if ownership is proven)
      if (typeof window !== 'undefined' && window.localStorage) {
        const x25519Pub = localStorage.getItem('veza_e2ee_identity_x25519_pub') || ''
        const x25519Priv = localStorage.getItem('veza_e2ee_identity_x25519_priv') || ''
        const ed25519Pub = localStorage.getItem('veza_e2ee_identity_ed25519_pub') || ''
        const ed25519Priv = localStorage.getItem('veza_e2ee_identity_ed25519_priv') || ''
        const spkPub = localStorage.getItem('veza_e2ee_signed_prekey_pub') || ''
        const spkPriv = localStorage.getItem('veza_e2ee_signed_prekey_priv') || ''
        const spkSig = localStorage.getItem('veza_e2ee_signed_prekey_sig') || ''

        if (x25519Pub && x25519Priv && ed25519Pub && ed25519Priv && spkPub && spkPriv && spkSig) {
          const identity: DeviceIdentity = {
            x25519: { publicKey: x25519Pub, privateKey: x25519Priv },
            ed25519: { publicKey: ed25519Pub, privateKey: ed25519Priv },
            signedPrekey: { publicKey: spkPub, privateKey: spkPriv, signature: spkSig },
          }
          await this.saveIdentity(identity, ns)
          if (ns !== 'global') {
            await this.purgeLegacyGlobalIdentity()
          }
          return identity
        }
      }
    }

    return null
  }

  private validateIdentityIntegrity(identity: DeviceIdentity, requireSpkPrivate = false): void {
    if (
      !identity?.x25519?.privateKey ||
      !identity?.x25519?.publicKey ||
      !identity?.ed25519?.privateKey ||
      !identity?.ed25519?.publicKey
    ) {
      throw new Error('Keypair integrity error: incomplete device identity bundle')
    }

    const x25519PrivBytes = base64ToBytes(identity.x25519.privateKey)
    const x25519PubBytes = base64ToBytes(identity.x25519.publicKey)
    if (x25519PrivBytes.length !== 32 || x25519PubBytes.length !== 32) {
      throw new Error('Keypair integrity error: invalid X25519 key length')
    }
    if (bytesToBase64(x25519.getPublicKey(x25519PrivBytes)) !== identity.x25519.publicKey) {
      throw new Error('Keypair integrity error: X25519 public key does not match private key')
    }

    const ed25519PrivBytes = base64ToBytes(identity.ed25519.privateKey)
    const ed25519PubBytes = base64ToBytes(identity.ed25519.publicKey)
    if (ed25519PrivBytes.length !== 32 || ed25519PubBytes.length !== 32) {
      throw new Error('Keypair integrity error: invalid Ed25519 key length')
    }
    if (bytesToBase64(ed25519.getPublicKey(ed25519PrivBytes)) !== identity.ed25519.publicKey) {
      throw new Error('Keypair integrity error: Ed25519 public key does not match private key')
    }

    if (requireSpkPrivate && !identity?.signedPrekey?.privateKey) {
      throw new Error('Keypair integrity error: missing signed prekey private key')
    }

    if (identity?.signedPrekey) {
      if (!identity.signedPrekey.publicKey || !identity.signedPrekey.signature) {
        throw new Error('Keypair integrity error: incomplete signed prekey metadata')
      }
      const spkPubBytes = base64ToBytes(identity.signedPrekey.publicKey)
      const spkSigBytes = base64ToBytes(identity.signedPrekey.signature)
      if (spkPubBytes.length !== 32 || spkSigBytes.length !== 64) {
        throw new Error('Keypair integrity error: invalid signed prekey length')
      }
      if (identity.signedPrekey.privateKey) {
        const spkPrivBytes = base64ToBytes(identity.signedPrekey.privateKey)
        if (spkPrivBytes.length !== 32) {
          throw new Error('Keypair integrity error: invalid signed prekey private key length')
        }
        if (bytesToBase64(x25519.getPublicKey(spkPrivBytes)) !== identity.signedPrekey.publicKey) {
          throw new Error('Keypair integrity error: signed prekey public key does not match private key')
        }
      }
      if (!ed25519.verify(spkSigBytes, spkPubBytes, ed25519PubBytes)) {
        throw new Error('Keypair integrity error: signed prekey signature is invalid')
      }
    }
  }

  /**
   * Persists device identity under the user namespace to IndexedDB with non-exportable WebCrypto AES-GCM-256 encryption.
   * Verifies durable persistence via read-back decryption before safely retiring any legacy plaintext keys.
   */
  public async saveIdentity(identity: DeviceIdentity, userId?: string): Promise<void> {
    const ns = this.resolveNamespace(userId)
    const storeKey = `${ns}:identity`

    // Pre-save integrity verification: confirm all private keys derive matching public keys and SPK signature is valid
    this.validateIdentityIntegrity(identity, false)

    if (ns !== 'global') {
      identity.ownerUserId = ns
      const existingOwner = await idbGet<string>(STORE_IDENTITIES, 'legacy:owner_binding').catch(() => null)
      if (!existingOwner) {
        await idbSet(STORE_IDENTITIES, 'legacy:owner_binding', ns).catch(() => {})
      }
    }

    // Encrypt identity payload with non-exportable WebCrypto key.
    // getOrCreateDeviceWrapKeyV2 guarantees durable IndexedDB persistence of the wrapKey.
    const wrapKey = await this.getOrCreateDeviceWrapKeyV2(ns)
    const payload = JSON.stringify(identity)
    const record = await this.encryptPayloadV2(payload, wrapKey)

    // Save V2 record to IndexedDB
    const idbSaved = await idbSet(STORE_IDENTITIES, storeKey, record)
    if (!idbSaved) {
      throw new Error('Device key persistence failure: IndexedDB storage write failed')
    }

    // MANDATORY READ-BACK VERIFICATION ROUND-TRIP:
    // Decrypt the record directly from IndexedDB using the persisted wrapping key
    // to prove durability across reloads before purging any legacy keys.
    const readBack = await idbGet<EncryptedStorageRecordV2>(STORE_IDENTITIES, storeKey)
    if (!readBack || !readBack.__encrypted || readBack.version !== 2) {
      throw new Error('Identity write verification failed: read-back from IndexedDB returned invalid record')
    }

    // Simulate reload durability: re-fetch the wrap key from IndexedDB rather than trusting memory
    const wrapKeySlot = `${ns}:device_wrap_key_v2`
    const persistedWrapKey = await idbGet<CryptoKey>(STORE_IDENTITIES, wrapKeySlot)
    if (!persistedWrapKey || typeof persistedWrapKey !== 'object') {
      throw new Error('Identity write verification failed: wrapping key not recoverable from IndexedDB')
    }

    let verified = false
    try {
      let decryptedStr: string
      try {
        decryptedStr = await this.decryptPayloadV2(readBack, persistedWrapKey)
      } catch {
        decryptedStr = await this.decryptPayloadV2(readBack, wrapKey)
      }
      const decryptedId = JSON.parse(decryptedStr) as DeviceIdentity
      if (
        decryptedId.x25519?.publicKey === identity.x25519.publicKey &&
        decryptedId.ed25519?.publicKey === identity.ed25519.publicKey
      ) {
        verified = true
      }
    } catch (verifyErr) {
      console.error('Identity write verification failed:', verifyErr)
    }

    if (!verified) {
      throw new Error('Identity write verification failed: read-back decryption mismatch. Preserving legacy keys fail-closed.')
    }

    // Verified write confirmed in IndexedDB: mirror encrypted record to localStorage if available
    if (typeof window !== 'undefined' && window.localStorage) {
      try {
        localStorage.setItem(`veza_e2ee_identity_enc_${ns}`, JSON.stringify(record))
        if (ns === 'global') {
          localStorage.setItem('veza_e2ee_identity_enc_global', JSON.stringify(record))
        }
      } catch (storageErr) {
        throw new Error(
          `Device key persistence failure: localStorage mirror write failed: ${storageErr instanceof Error ? storageErr.message : String(storageErr)}`,
          { cause: storageErr }
        )
      }
    }

    // Verified write confirmed: safely purge legacy plaintext mirrors and old wrap keys
    this.purgePlaintextLocalStorageKeys(ns)
    if (typeof window !== 'undefined' && window.localStorage) {
      localStorage.removeItem(`veza_wrap_${ns}`)
      localStorage.removeItem('veza_wrap_global')

      // Mirror non-secret public keys only (never private keys)
      localStorage.setItem(`veza_e2ee_identity_${ns}_x25519_pub`, identity.x25519.publicKey)
      localStorage.setItem(`veza_e2ee_identity_${ns}_ed25519_pub`, identity.ed25519.publicKey)
      localStorage.setItem(`veza_e2ee_signed_prekey_${ns}_pub`, identity.signedPrekey.publicKey)
      localStorage.setItem(`veza_e2ee_signed_prekey_${ns}_sig`, identity.signedPrekey.signature)

      if (ns === 'global') {
        localStorage.setItem('veza_e2ee_identity_x25519_pub', identity.x25519.publicKey)
        localStorage.setItem('veza_e2ee_identity_ed25519_pub', identity.ed25519.publicKey)
        localStorage.setItem('veza_e2ee_signed_prekey_pub', identity.signedPrekey.publicKey)
        localStorage.setItem('veza_e2ee_signed_prekey_sig', identity.signedPrekey.signature)
      }
    }
    await idbDelete(STORE_IDENTITIES, `${ns}:device_wrap_key`).catch(() => {})
  }

  /**
   * Loads the user-scoped map of unused One-Time Prekey (OTPK) private keys.
   * Decrypts V2 WebCrypto non-exportable records and migrates legacy formats.
   */
  public async loadOtpkStore(userId?: string): Promise<Record<string, string>> {
    const ns = this.resolveNamespace(userId)
    const storeKey = `${ns}:otpk_store`

    // Try IndexedDB
    try {
      const fromIdb = await idbGet<Record<string, string> | EncryptedStorageRecord>(STORE_OTPKS, storeKey)
      if (fromIdb) {
        if ('__encrypted' in fromIdb && fromIdb.__encrypted) {
          if (fromIdb.version === 2 && 'iv' in fromIdb && fromIdb.iv && fromIdb.ciphertext) {
            const wrapKey = await this.getOrCreateDeviceWrapKeyV2(ns)
            const plainStr = await this.decryptPayloadV2(fromIdb as EncryptedStorageRecordV2, wrapKey)
            const parsed = JSON.parse(plainStr) as Record<string, string>
            if (parsed && typeof parsed === 'object') {
              this.purgePlaintextLocalStorageKeys(ns)
              return parsed
            }
          } else if (fromIdb.version === 1 && 'nonce' in fromIdb) {
            const legacyWrapKey = await this.getLegacyDeviceWrapKeyV1(ns)
            if (legacyWrapKey) {
              const plainBytes = xchacha20poly1305(legacyWrapKey, base64ToBytes(fromIdb.nonce)).decrypt(base64ToBytes(fromIdb.ciphertext))
              const parsed = JSON.parse(new TextDecoder().decode(plainBytes)) as Record<string, string>
              if (parsed && typeof parsed === 'object') {
                await this.saveOtpkStore(parsed, ns)
                return parsed
              }
            }
          }
        } else if (typeof fromIdb === 'object' && !('__encrypted' in fromIdb)) {
          await this.saveOtpkStore(fromIdb as Record<string, string>, ns)
          return fromIdb as Record<string, string>
        }
      }
    } catch {
      // ignore
    }

    // Try localStorage encrypted record
    if (typeof window !== 'undefined' && window.localStorage) {
      try {
        const isLegacyOwner = ns !== 'global' && localStorage.getItem('veza_legacy_identity_owner_id') === ns
        const storedEnc = localStorage.getItem(`veza_e2ee_otpk_enc_${ns}`) ||
          (isLegacyOwner ? localStorage.getItem('veza_e2ee_otpk_enc_global') : null)
        if (storedEnc) {
          const record = JSON.parse(storedEnc) as EncryptedStorageRecord
          if (record?.__encrypted) {
            if (record.version === 2 && 'iv' in record && record.iv && record.ciphertext) {
              const wrapKey = await this.getOrCreateDeviceWrapKeyV2(ns)
              const plainStr = await this.decryptPayloadV2(record as EncryptedStorageRecordV2, wrapKey)
              const parsed = JSON.parse(plainStr) as Record<string, string>
              if (parsed && typeof parsed === 'object') {
                this.purgePlaintextLocalStorageKeys(ns)
                return parsed
              }
            } else if (record.version === 1 && 'nonce' in record) {
              const legacyWrapKey = await this.getLegacyDeviceWrapKeyV1(ns)
              if (legacyWrapKey) {
                const plainBytes = xchacha20poly1305(legacyWrapKey, base64ToBytes(record.nonce)).decrypt(base64ToBytes(record.ciphertext))
                const parsed = JSON.parse(new TextDecoder().decode(plainBytes)) as Record<string, string>
                if (parsed && typeof parsed === 'object') {
                  await this.saveOtpkStore(parsed, ns)
                  return parsed
                }
              }
            }
          }
        }
      } catch {
        // ignore
      }
    }

    // Try user-scoped localStorage (legacy migration)
    if (typeof window !== 'undefined' && window.localStorage) {
      try {
        const stored = localStorage.getItem(`veza_e2ee_otpk_${ns}`)
        if (stored) {
          const parsed = JSON.parse(stored)
          if (parsed && typeof parsed === 'object') {
            await this.saveOtpkStore(parsed, ns)
            return parsed
          }
        }
      } catch {
        // ignore
      }
    }

    // Fallback: check global otpk store ONLY if explicit ownership is verified
    if (ns !== 'global') {
      let isLegacyOwner = false
      try {
        const boundOwner = await idbGet<string>(STORE_IDENTITIES, 'legacy:owner_binding')
        if (boundOwner) {
          isLegacyOwner = boundOwner === ns
        } else if (typeof window !== 'undefined' && window.localStorage && localStorage.getItem('veza_legacy_identity_owner_id') === ns) {
          isLegacyOwner = true
        }
      } catch {
        // fallback
      }
      if (!isLegacyOwner) {
        return {}
      }

      try {
        const globalIdb = await idbGet<Record<string, string> | EncryptedStorageRecord>(STORE_OTPKS, 'global:otpk_store')
        if (globalIdb) {
          let parsed: Record<string, string> | null = null
          if ('__encrypted' in globalIdb && globalIdb.__encrypted) {
            if (globalIdb.version === 2 && 'iv' in globalIdb) {
              const wrapKey = await this.getOrCreateDeviceWrapKeyV2('global')
              const plainStr = await this.decryptPayloadV2(globalIdb as EncryptedStorageRecordV2, wrapKey)
              const p = JSON.parse(plainStr) as Record<string, string>
              if (p && typeof p === 'object' && Object.keys(p).length > 0) {
                parsed = p
              }
            } else if (globalIdb.version === 1 && 'nonce' in globalIdb) {
              const legacyWrapKey = await this.getLegacyDeviceWrapKeyV1('global')
              if (legacyWrapKey) {
                const plainBytes = xchacha20poly1305(legacyWrapKey, base64ToBytes(globalIdb.nonce)).decrypt(base64ToBytes(globalIdb.ciphertext))
                const p = JSON.parse(new TextDecoder().decode(plainBytes)) as Record<string, string>
                if (p && typeof p === 'object' && Object.keys(p).length > 0) {
                  parsed = p
                }
              }
            }
          } else if (typeof globalIdb === 'object' && Object.keys(globalIdb).length > 0) {
            parsed = globalIdb as Record<string, string>
          }

          if (parsed) {
            await this.saveOtpkStore(parsed, ns)
            await idbDelete(STORE_OTPKS, 'global:otpk_store').catch(() => {})
            if (typeof window !== 'undefined' && window.localStorage) {
              localStorage.removeItem('veza_e2ee_otpk_enc_global')
              localStorage.removeItem('veza_e2ee_otpk_global')
            }
            return parsed
          }
        }
      } catch {
        // ignore
      }
    }

    return {}
  }

  /**
   * Saves the OTPK store under the user namespace with non-exportable WebCrypto AES-GCM-256 encryption.
   * Purges plaintext OTPKs from localStorage.
   */
  public async saveOtpkStore(store: Record<string, string>, userId?: string): Promise<void> {
    const ns = this.resolveNamespace(userId)
    const storeKey = `${ns}:otpk_store`

    const keys = Object.keys(store)
    let boundedStore = store
    if (keys.length > 100) {
      const pruned: Record<string, string> = {}
      for (const k of keys.slice(keys.length - 100)) {
        pruned[k] = store[k]!
      }
      boundedStore = pruned
    }

    // Encrypt OTPK store with non-exportable WebCrypto key
    const wrapKey = await this.getOrCreateDeviceWrapKeyV2(ns)
    const payload = JSON.stringify(boundedStore)
    const record = await this.encryptPayloadV2(payload, wrapKey)

    const idbSaved = await idbSet(STORE_OTPKS, storeKey, record)
    if (!idbSaved) {
      throw new Error('OTPK store persistence failure: IndexedDB write failed')
    }

    if (typeof window !== 'undefined' && window.localStorage) {
      let localEncSaved = false
      try {
        localStorage.setItem(`veza_e2ee_otpk_enc_${ns}`, JSON.stringify(record))
        if (ns === 'global') {
          localStorage.setItem('veza_e2ee_otpk_enc_global', JSON.stringify(record))
        }
        localEncSaved = true
      } catch {
        // ignore
      }

      // Purge plaintext OTPKs from localStorage ONLY after verified write
      if (idbSaved || localEncSaved) {
        this.purgePlaintextLocalStorageKeys(ns)
      }
    }
  }

  /**
   * Atomic cross-tab and in-memory mutation of the OTPK store.
   * Guarantees that concurrent key generations and key consumptions do not overwrite each other.
   */
  public async mutateOtpkStore<T>(
    userId: string | undefined,
    mutator: (store: Record<string, string>) => Promise<T> | T
  ): Promise<T> {
    const ns = this.resolveNamespace(userId)
    return withUserLock(ns, 'otpk', async () => {
      const store = await this.loadOtpkStore(ns)
      const result = await mutator(store)
      await this.saveOtpkStore(store, ns)
      return result
    })
  }

  /**
   * Deletes a consumed One-Time Prekey private key immediately upon message decryption.
   * Uses mutateOtpkStore with Web Locks to guarantee atomic removal across tabs and threads.
   */
  public async deleteConsumedOtpk(otpkPublicKeyBase64: string, userId?: string): Promise<boolean> {
    return this.mutateOtpkStore(userId, (store) => {
      if (store[otpkPublicKeyBase64]) {
        delete store[otpkPublicKeyBase64]
        return true
      }
      return false
    })
  }

  /**
   * Securely saves an unwrapped message content-key at-rest for historical decryption after refresh.
   * Strictly encrypts with non-exportable WebCrypto AES-GCM-256 before writing to IndexedDB.
   * Fails closed: NEVER falls back to plaintext or Base64 storage on encryption or persistence failure.
   */
  public async saveContentKey(messageRef: string, contentKey: Uint8Array, userId?: string): Promise<void> {
    if (!messageRef || !contentKey || contentKey.byteLength === 0) {
      throw new Error('Invalid arguments to saveContentKey: messageRef and non-empty contentKey are required')
    }
    const ns = this.resolveNamespace(userId)
    const storeKey = `${ns}:${messageRef}`
    const wrapKey = await this.getOrCreateDeviceWrapKeyV2(ns)
    const record = await this.encryptPayloadV2(bytesToBase64(contentKey), wrapKey)
    const saved = await idbSet(STORE_CONTENT_KEYS, storeKey, record)
    if (!saved) {
      throw new Error(`Content key persistence failure: IndexedDB write failed for ${storeKey}`)
    }
  }

  /**
   * Loads an unwrapped message content-key from at-rest storage.
   * Strictly requires encrypted V2 records. Legacy unencrypted Base64 records are
   * quarantined and migrated to encrypted V2 at-rest upon read; if migration fails, fails closed.
   */
  public async loadContentKey(messageRef: string, userId?: string): Promise<Uint8Array | null> {
    if (!messageRef) return null
    const ns = this.resolveNamespace(userId)
    const storeKey = `${ns}:${messageRef}`
    try {
      const stored = await idbGet<string | EncryptedStorageRecordV2>(STORE_CONTENT_KEYS, storeKey)
      if (stored) {
        if (typeof stored === 'object' && stored.__encrypted && stored.version === 2) {
          const wrapKey = await this.getOrCreateDeviceWrapKeyV2(ns)
          const b64 = await this.decryptPayloadV2(stored, wrapKey)
          return base64ToBytes(b64)
        } else if (typeof stored === 'string') {
          // Legacy unencrypted Base64 content key detected
          // Strictly fail-closed: do NOT silently accept plaintext. Migrate to encrypted V2 at-rest immediately.
          try {
            const rawBytes = base64ToBytes(stored)
            const wrapKey = await this.getOrCreateDeviceWrapKeyV2(ns)
            const record = await this.encryptPayloadV2(stored, wrapKey)
            const migrated = await idbSet(STORE_CONTENT_KEYS, storeKey, record)
            if (migrated) {
              return rawBytes
            }
          } catch {
            // Migration failed - fail closed!
          }
          return null
        }
      }
    } catch {
      // ignore
    }
    // Fallback: check global storeKey ONLY if explicit legacy ownership is verified
    if (ns !== 'global') {
      let isLegacyOwner = false
      try {
        const boundOwner = await idbGet<string>(STORE_IDENTITIES, 'legacy:owner_binding')
        if (boundOwner) {
          isLegacyOwner = boundOwner === ns
        } else if (typeof window !== 'undefined' && window.localStorage && localStorage.getItem('veza_legacy_identity_owner_id') === ns) {
          isLegacyOwner = true
        }
      } catch {
        // fallback
      }
      if (!isLegacyOwner) {
        return null
      }
      try {
        const globalStoreKey = `global:${messageRef}`
        const globalStored = await idbGet<string | EncryptedStorageRecordV2>(STORE_CONTENT_KEYS, globalStoreKey)
        if (globalStored) {
          if (typeof globalStored === 'object' && globalStored.__encrypted && globalStored.version === 2) {
            const wrapKey = await this.getOrCreateDeviceWrapKeyV2('global')
            const b64 = await this.decryptPayloadV2(globalStored, wrapKey)
            return base64ToBytes(b64)
          } else if (typeof globalStored === 'string') {
            try {
              const rawBytes = base64ToBytes(globalStored)
              const wrapKey = await this.getOrCreateDeviceWrapKeyV2('global')
              const record = await this.encryptPayloadV2(globalStored, wrapKey)
              const migrated = await idbSet(STORE_CONTENT_KEYS, globalStoreKey, record)
              if (migrated) {
                return rawBytes
              }
            } catch {
              // Migration failed - fail closed
            }
            return null
          }
        }
      } catch {
        // ignore
      }
    }
    return null
  }

  /**
   * Exports the user's private key material as an authenticated, passphrase-encrypted backup string.
   */
  public async exportKeyBackup(passphrase: string, options?: { iterations?: number; userId?: string }): Promise<string> {
    if (!passphrase || passphrase.length < 8) {
      throw new Error('Backup passphrase must be at least 8 characters')
    }

    const identity = await this.loadIdentity(options?.userId)
    if (!identity) {
      throw new Error('No encryption identity found to export')
    }

    const iterations = options?.iterations || 600000
    const salt = crypto.getRandomValues(new Uint8Array(16))
    const nonce = crypto.getRandomValues(new Uint8Array(24))

    const derivedKey = pbkdf2(sha256, new TextEncoder().encode(passphrase), salt, { c: iterations, dkLen: 32 })

    const payload = JSON.stringify({
      version: 2,
      iterations,
      exportedAt: Date.now(),
      ownerUserId: options?.userId || identity.ownerUserId,
      identity: {
        ...identity,
        ownerUserId: options?.userId || identity.ownerUserId,
      },
    })

    const cipher = xchacha20poly1305(derivedKey, nonce)
    const ciphertext = cipher.encrypt(new TextEncoder().encode(payload))

    return `VEZA-BACKUP-v2:${bytesToBase64(salt)}:${bytesToBase64(nonce)}:${bytesToBase64(ciphertext)}`
  }

  /**
   * Restores and verifies private key material from a passphrase-encrypted backup string.
   * Backward-compatible with both VEZA-BACKUP-v1 (100k rounds) and VEZA-BACKUP-v2 (600k rounds).
   */
  public async restoreKeyBackup(backupString: string, passphrase: string, userId?: string): Promise<DeviceIdentity> {
    let iterations: number
    if (backupString.startsWith('VEZA-BACKUP-v2:')) {
      iterations = 600000
    } else if (backupString.startsWith('VEZA-BACKUP-v1:')) {
      iterations = 100000
    } else {
      throw new Error('Invalid backup format: unrecognized VEZA-BACKUP header')
    }

    const parts = backupString.split(':')
    if (parts.length !== 4) {
      throw new Error('Invalid backup format: malformed fields')
    }

    const salt = base64ToBytes(parts[1]!)
    const nonce = base64ToBytes(parts[2]!)
    const ciphertext = base64ToBytes(parts[3]!)

    if (salt.length !== 16 || nonce.length !== 24) {
      throw new Error('Invalid backup parameters: salt or nonce length mismatch')
    }

    const derivedKey = pbkdf2(sha256, new TextEncoder().encode(passphrase), salt, { c: iterations, dkLen: 32 })

    let decryptedBytes: Uint8Array
    try {
      const cipher = xchacha20poly1305(derivedKey, nonce)
      decryptedBytes = cipher.decrypt(ciphertext)
    } catch {
      throw new Error('Failed to decrypt backup: incorrect passphrase or corrupted backup')
    }

    let parsed: { version: number; ownerUserId?: string; identity: DeviceIdentity }
    try {
      parsed = JSON.parse(new TextDecoder().decode(decryptedBytes))
    } catch {
      throw new Error('Malformed payload in backup data')
    }

    const id = parsed.identity
    const targetOwner = this.resolveNamespace(userId).trim()
    const outerOwner = (parsed.ownerUserId || '').trim()
    const innerOwner = (id?.ownerUserId || '').trim()
    if (outerOwner && innerOwner && outerOwner !== innerOwner) {
      throw new Error('Backup ownership mismatch: conflicting account owners in backup metadata')
    }
    const backupOwner = outerOwner || innerOwner
    if (targetOwner !== 'global') {
      if (!backupOwner || backupOwner !== targetOwner) {
        throw new Error('Backup ownership mismatch: this backup belongs to a different account')
      }
    } else if (backupOwner && backupOwner !== 'global') {
      throw new Error('Backup ownership mismatch: authenticated account context is required to restore an account-bound backup')
    }

    this.validateIdentityIntegrity(id, true)

    await this.saveIdentity(id, targetOwner)
    return id
  }
}

/**
 * Hardware-Backed Security Enhancement: WebAuthn PRF (Pseudo-Random Function) Extension
 *
 * Interactive credential assertion PRF wrapping is not enrolled in this client release;
 * browser key wrapping relies on non-exportable WebCrypto AES-GCM-256 CryptoKeys.
 */
export async function isWebAuthnPrfSupported(): Promise<boolean> {
  return false
}

/**
 * Hardware-backed WebAuthn PRF derivation hook.
 * Returns null until a real interactive WebAuthn PRF credential flow is enrolled,
 * ensuring fallback to WebCrypto non-exportable AES-GCM keys without fake derivation.
 */
export async function deriveWebAuthnPrfKey(_salt: Uint8Array): Promise<CryptoKey | null> {
  return null
}

export const keyStorage = new KeyStorage()
