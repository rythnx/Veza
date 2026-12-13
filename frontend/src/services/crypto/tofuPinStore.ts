/**
 * VEZA Trust-On-First-Use (TOFU) Contact Identity Pinning Store
 *
 * Implements:
 *   - Account-scoped contact identity pinning backed by veza_crypto_v2 IndexedDB
 *   - Automatic first-contact pinning
 *   - Cryptographic detection of identity key modifications
 *   - Key-change event history audit log
 *   - Explicit user override / acknowledgment mechanism
 *   - Deterministic 12-digit Safety Number calculation binding both X25519 & Ed25519 keys
 */

import { sha256 } from '@noble/hashes/sha2.js'
import {
  idbGet,
  idbSet,
  idbGetAllKeys,
  STORE_TOFU_PINS,
} from './cryptoDb.ts'

export interface KeyChangeEvent {
  timestamp: number
  oldIdentityPublicKey: string
  oldIdentitySigningKey: string
  newIdentityPublicKey: string
  newIdentitySigningKey: string
  reason: 'detected' | 'accepted_by_user'
}

export interface PinnedContactIdentity {
  userId: string
  identityPublicKey: string // X25519 base64
  identitySigningKey: string // Ed25519 base64
  pinnedAt: number
  lastVerifiedAt: number
  status: 'trusted' | 'key_changed' | 'verified_safety_number'
  history: KeyChangeEvent[]
}

export class KeyPinningMismatchError extends Error {
  public readonly userId: string
  public readonly pinnedIdentity: PinnedContactIdentity
  public readonly newPublicKey: string
  public readonly newSigningKey: string

  constructor(
    userId: string,
    pinned: PinnedContactIdentity,
    newPublicKey: string,
    newSigningKey: string
  ) {
    super(
      `SECURITY ALERT: Contact identity key changed for user ${userId}. Possible server substitution or new device. Explicit user verification required.`
    )
    this.name = 'KeyPinningMismatchError'
    this.userId = userId
    this.pinnedIdentity = pinned
    this.newPublicKey = newPublicKey
    this.newSigningKey = newSigningKey
  }
}

const LOCAL_STORAGE_KEY_PREFIX = 'veza_tofu_pin_'

export class TofuPinStore {
  private currentUserId: string | null = null
  private onKeyChangeAccepted?: (userId: string) => void

  public setOnKeyChangeAccepted(cb: (userId: string) => void): void {
    this.onKeyChangeAccepted = cb
  }

  public setCurrentUserId(userId: string | null): void {
    this.currentUserId = userId
  }

  private resolveNamespace(): string {
    return this.currentUserId || 'global'
  }

  private getStoreKey(contactId: string): string {
    return `${this.resolveNamespace()}:${contactId}`
  }

  /**
   * Retrieves the pinned identity for a contact.
   */
  public async getPin(contactId: string): Promise<PinnedContactIdentity | null> {
    const storeKey = this.getStoreKey(contactId)

    // 1. Try IndexedDB in veza_crypto_v2
    try {
      const pin = await idbGet<PinnedContactIdentity>(STORE_TOFU_PINS, storeKey)
      if (pin && pin.identityPublicKey && pin.identitySigningKey) {
        return pin
      }
    } catch {
      // fallback
    }

    // 2. Fallback to localStorage
    if (typeof window !== 'undefined' && window.localStorage) {
      try {
        const stored = localStorage.getItem(`${LOCAL_STORAGE_KEY_PREFIX}${storeKey}`)
          || localStorage.getItem(`${LOCAL_STORAGE_KEY_PREFIX}${contactId}`)
        if (stored) {
          const parsed = JSON.parse(stored) as PinnedContactIdentity
          if (parsed?.identityPublicKey && parsed?.identitySigningKey) {
            await idbSet(STORE_TOFU_PINS, storeKey, parsed).catch(() => {})
            return parsed
          }
        }
      } catch {
        // ignore
      }
    }

    return null
  }

  /**
   * Saves or updates a pinned identity.
   * Fails closed: if both IndexedDB and localStorage fail, throws an explicit error
   * to prevent silent establishment of unpersisted/temporary trust.
   */
  public async savePin(pin: PinnedContactIdentity): Promise<void> {
    const storeKey = this.getStoreKey(pin.userId)
    let idbSuccess: boolean
    try {
      idbSuccess = await idbSet(STORE_TOFU_PINS, storeKey, pin)
    } catch {
      idbSuccess = false
    }

    let localSuccess = false
    if (typeof window !== 'undefined' && window.localStorage) {
      try {
        localStorage.setItem(`${LOCAL_STORAGE_KEY_PREFIX}${storeKey}`, JSON.stringify(pin))
        if (this.resolveNamespace() === 'global') {
          localStorage.setItem(`${LOCAL_STORAGE_KEY_PREFIX}${pin.userId}`, JSON.stringify(pin))
        }
        localSuccess = true
      } catch {
        localSuccess = false
      }
    }

    if (!idbSuccess && !localSuccess) {
      throw new Error(
        `TOFU persistence failure: unable to durably store contact identity pin for user ${pin.userId}. Both IndexedDB and localStorage failed. Operation blocked to prevent silent trust exploitation.`
      )
    }
  }

  /**
   * Verifies an incoming prekey bundle's identity against existing TOFU pin.
   * If unpinned: establishes initial pin and returns { status: 'pinned' }.
   * If pinned and matches: updates lastVerifiedAt and returns { status: 'valid' }.
   * If pinned and mismatch: marks pin as 'key_changed', records history, and throws KeyPinningMismatchError.
   */
  public async verifyOrPin(
    userId: string,
    identityPublicKey: string,
    identitySigningKey: string
  ): Promise<PinnedContactIdentity> {
    const existing = await this.getPin(userId)

    if (!existing) {
      const newPin: PinnedContactIdentity = {
        userId,
        identityPublicKey,
        identitySigningKey,
        pinnedAt: Date.now(),
        lastVerifiedAt: Date.now(),
        status: 'trusted',
        history: [],
      }
      await this.savePin(newPin)
      return newPin
    }

    const pubMatches = existing.identityPublicKey === identityPublicKey
    const signMatches = existing.identitySigningKey === identitySigningKey

    if (pubMatches && signMatches) {
      existing.lastVerifiedAt = Date.now()
      if (existing.status === 'key_changed') {
        existing.status = 'trusted'
      }
      await this.savePin(existing)
      return existing
    }

    existing.status = 'key_changed'
    existing.history.push({
      timestamp: Date.now(),
      oldIdentityPublicKey: existing.identityPublicKey,
      oldIdentitySigningKey: existing.identitySigningKey,
      newIdentityPublicKey: identityPublicKey,
      newIdentitySigningKey: identitySigningKey,
      reason: 'detected',
    })

    await this.savePin(existing)

    throw new KeyPinningMismatchError(userId, existing, identityPublicKey, identitySigningKey)
  }

  /**
   * Explicit user acknowledgment / override of a key change.
   */
  public async acceptKeyChange(
    userId: string,
    newIdentityPublicKey: string,
    newIdentitySigningKey: string
  ): Promise<PinnedContactIdentity> {
    const existing = await this.getPin(userId)
    const oldPub = existing ? existing.identityPublicKey : ''
    const oldSign = existing ? existing.identitySigningKey : ''

    const updatedPin: PinnedContactIdentity = {
      userId,
      identityPublicKey: newIdentityPublicKey,
      identitySigningKey: newIdentitySigningKey,
      pinnedAt: existing ? existing.pinnedAt : Date.now(),
      lastVerifiedAt: Date.now(),
      status: 'trusted',
      history: existing
        ? [
            ...existing.history,
            {
              timestamp: Date.now(),
              oldIdentityPublicKey: oldPub,
              oldIdentitySigningKey: oldSign,
              newIdentityPublicKey,
              newIdentitySigningKey,
              reason: 'accepted_by_user',
            },
          ]
        : [],
    }

    await this.savePin(updatedPin)
    this.onKeyChangeAccepted?.(userId)
    return updatedPin
  }

  public acceptNewIdentity(
    userId: string,
    newIdentityPublicKey: string,
    newIdentitySigningKey: string
  ): Promise<PinnedContactIdentity> {
    return this.acceptKeyChange(userId, newIdentityPublicKey, newIdentitySigningKey)
  }

  /**
   * Marks a contact identity as manually verified via out-of-band safety number.
   */
  public async markSafetyNumberVerified(userId: string): Promise<PinnedContactIdentity> {
    const pin = await this.getPin(userId)
    if (!pin) {
      throw new Error(`Cannot verify safety number: no pinned identity found for user ${userId}`)
    }
    pin.status = 'verified_safety_number'
    pin.lastVerifiedAt = Date.now()
    await this.savePin(pin)
    return pin
  }

  /**
   * Lists all pinned contact identities under the current user namespace.
   */
  public async listAllPins(): Promise<PinnedContactIdentity[]> {
    const prefix = `${this.resolveNamespace()}:`
    const allKeys = await idbGetAllKeys(STORE_TOFU_PINS)
    const matchingKeys = allKeys.filter((k) => k.startsWith(prefix) || (this.resolveNamespace() === 'global' && !k.includes(':')))

    const pins: PinnedContactIdentity[] = []
    for (const key of matchingKeys) {
      const pin = await idbGet<PinnedContactIdentity>(STORE_TOFU_PINS, key)
      if (pin) pins.push(pin)
    }

    // Also collect from localStorage if any
    if (typeof window !== 'undefined' && window.localStorage) {
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i)
        if (k && k.startsWith(`${LOCAL_STORAGE_KEY_PREFIX}${prefix}`)) {
          try {
            const raw = localStorage.getItem(k)
            if (raw) {
              const p = JSON.parse(raw) as PinnedContactIdentity
              if (p?.userId && !pins.some((existing) => existing.userId === p.userId)) {
                pins.push(p)
              }
            }
          } catch {
            // ignore
          }
        }
      }
    }

    return pins
  }

  /**
   * Computes a deterministic, commutative 12-digit Safety Number.
   * Supports both object-based arguments and 4-string arguments.
   */
  public calculateSafetyNumber(
    a: string | { userId?: string; identityPublicKey: string; identitySigningKey?: string },
    b: string | { userId?: string; identityPublicKey: string; identitySigningKey?: string },
    c?: string,
    d?: string
  ): string {
    let aPub: string
    let aSig: string
    let bPub = ''
    let bSig = ''

    if (typeof a === 'object' && a !== null) {
      aPub = a.identityPublicKey || ''
      aSig = a.identitySigningKey || aPub
    } else {
      aPub = String(a || '')
      aSig = String(b || aPub)
    }

    if (typeof b === 'object' && b !== null) {
      bPub = b.identityPublicKey || ''
      bSig = b.identitySigningKey || bPub
    } else if (c !== undefined) {
      bPub = String(c || '')
      bSig = String(d || bPub)
    }

    return this.computeSafetyNumber(aPub, aSig, bPub, bSig)
  }

  public computeSafetyNumber(
    aliceIdPub: string,
    aliceSignPub: string,
    bobIdPub: string,
    bobSignPub: string
  ): string {
    const clean = (s: string) => s.trim().replace(/\s+/g, '')
    const idA = clean(aliceIdPub)
    const signA = clean(aliceSignPub)
    const idB = clean(bobIdPub)
    const signB = clean(bobSignPub)

    const party1 = `${idA}:${signA}`
    const party2 = `${idB}:${signB}`

    const [first, second] = party1.localeCompare(party2) <= 0 ? [party1, party2] : [party2, party1]
    const combinedBytes = new TextEncoder().encode(`VEZA-SAFETY-v1:${first}|${second}`)
    const digest = sha256(combinedBytes)

    let digits = ''
    for (let i = 0; i < 6; i++) {
      const val = ((digest[i * 4]! << 24) | (digest[i * 4 + 1]! << 16) | (digest[i * 4 + 2]! << 8) | digest[i * 4 + 3]!) >>> 0
      digits += String(val % 100).padStart(2, '0')
    }

    return `${digits.slice(0, 4)} ${digits.slice(4, 8)} ${digits.slice(8, 12)}`
  }
}

export const tofuPinStore = new TofuPinStore()
