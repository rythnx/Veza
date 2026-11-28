/**
 * VEZA Security Remediation Phase 1: Critical P0 Regression Test Suite
 *
 * Verifies the remediation of:
 *   - P0.2: Plaintext Content-Key Persistence Fallback (keyStorage.ts)
 *   - P0.3: Device Wrapping-Key Persistence & Identity Durability (keyStorage.ts)
 */

import { test } from 'node:test'
import assert from 'node:assert'
import { KeyStorage } from '../src/services/crypto/keyStorage.ts'
import {
  idbGet,
  idbSet,
  STORE_IDENTITIES,
  STORE_CONTENT_KEYS,
} from '../src/services/crypto/cryptoDb.ts'
import { bytesToBase64, base64ToBytes } from '../src/services/crypto/cryptoService.ts'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'

function createMockStorage() {
  const store = new Map()
  return {
    getItem: (k) => store.get(k) || null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    clear: () => store.clear(),
    get length() { return store.size },
    key: (i) => Array.from(store.keys())[i] || null,
    dump: () => Object.fromEntries(store.entries()),
  }
}

function createMockIndexedDB() {
  const stores = new Map()
  const getStore = (name) => {
    const key = Array.isArray(name) ? name[0] : name
    if (!stores.has(key)) stores.set(key, new Map())
    return stores.get(key)
  }
  return {
    open: () => {
      const db = {
        objectStoreNames: { contains: () => true },
        createObjectStore: () => {},
        transaction: (storeName) => {
          const map = getStore(storeName)
          return {
            objectStore: () => ({
              get: (k) => {
                const req = { onsuccess: null, onerror: null, result: map.get(k) ?? null }
                queueMicrotask(() => req.onsuccess && req.onsuccess())
                return req
              },
              put: (v, k) => {
                map.set(k, v)
                const req = { onsuccess: null, onerror: null, result: k }
                queueMicrotask(() => req.onsuccess && req.onsuccess())
                return req
              },
              delete: (k) => {
                map.delete(k)
                const req = { onsuccess: null, onerror: null }
                queueMicrotask(() => req.onsuccess && req.onsuccess())
                return req
              },
              getAllKeys: () => {
                const req = { onsuccess: null, onerror: null, result: Array.from(map.keys()) }
                queueMicrotask(() => req.onsuccess && req.onsuccess())
                return req
              },
            }),
          }
        },
      }
      const req = { onsuccess: null, onerror: null, result: db }
      queueMicrotask(() => req.onsuccess && req.onsuccess())
      return req
    },
    _stores: stores,
  }
}

function generateValidIdentity() {
  const xPriv = crypto.getRandomValues(new Uint8Array(32))
  const xPub = x25519.getPublicKey(xPriv)
  const edPriv = crypto.getRandomValues(new Uint8Array(32))
  const edPub = ed25519.getPublicKey(edPriv)
  const spkPriv = crypto.getRandomValues(new Uint8Array(32))
  const spkPub = x25519.getPublicKey(spkPriv)
  const sig = ed25519.sign(spkPub, edPriv)

  return {
    x25519: {
      publicKey: bytesToBase64(xPub),
      privateKey: bytesToBase64(xPriv),
    },
    ed25519: {
      publicKey: bytesToBase64(edPub),
      privateKey: bytesToBase64(edPriv),
    },
    signedPrekey: {
      publicKey: bytesToBase64(spkPub),
      privateKey: bytesToBase64(spkPriv),
      signature: bytesToBase64(sig),
    },
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// P0.2 Regression Tests: Plaintext Content-Key Persistence Fallback
// ─────────────────────────────────────────────────────────────────────────────

test('P0.2: Content keys are encrypted with AES-GCM-256 and never stored in plaintext', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const keyStorage = new KeyStorage()
  const ns = 'user-p02-test'
  const messageRef = 'msg-ref-12345'
  const rawContentKey = crypto.getRandomValues(new Uint8Array(32))

  await keyStorage.saveContentKey(messageRef, rawContentKey, ns)

  // Direct inspection of IndexedDB store: must be an encrypted V2 record
  const storeKey = `${ns}:${messageRef}`
  const storedRecord = await idbGet(STORE_CONTENT_KEYS, storeKey)

  assert.ok(storedRecord, 'Record must be saved in IndexedDB')
  assert.strictEqual(typeof storedRecord, 'object', 'Record must not be a raw string or primitive')
  assert.strictEqual(storedRecord.__encrypted, true, '__encrypted flag must be true')
  assert.strictEqual(storedRecord.version, 2, 'Version must be 2')
  assert.ok(storedRecord.ciphertext, 'Ciphertext must be present')
  assert.ok(storedRecord.iv, 'IV must be present')

  // Verify that raw Base64 bytes do NOT appear anywhere in the stored record
  const rawBase64 = bytesToBase64(rawContentKey)
  assert.notStrictEqual(storedRecord, rawBase64)
  assert.notStrictEqual(storedRecord.ciphertext, rawBase64)

  // Verify round-trip decryption
  const loaded = await keyStorage.loadContentKey(messageRef, ns)
  assert.ok(loaded, 'Loaded key must not be null')
  assert.deepStrictEqual(loaded, rawContentKey, 'Decrypted key must match original raw bytes byte-for-byte')
})

test('P0.2: Empty or invalid content keys fail closed and are rejected', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const keyStorage = new KeyStorage()

  await assert.rejects(
    async () => {
      await keyStorage.saveContentKey('', new Uint8Array(32), 'test-user')
    },
    /Invalid arguments to saveContentKey/
  )

  await assert.rejects(
    async () => {
      await keyStorage.saveContentKey('msg-1', new Uint8Array(0), 'test-user')
    },
    /Invalid arguments to saveContentKey/
  )
})

test('P0.2: Legacy unencrypted Base64 content keys are migrated to encrypted V2 at-rest upon load', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const ns = 'user-legacy-migration'
  const messageRef = 'msg-legacy-999'
  const storeKey = `${ns}:${messageRef}`
  const rawContentKey = crypto.getRandomValues(new Uint8Array(32))
  const legacyBase64 = bytesToBase64(rawContentKey)

  // Seed raw legacy unencrypted Base64 directly into IndexedDB
  await idbSet(STORE_CONTENT_KEYS, storeKey, legacyBase64)

  const keyStorage = new KeyStorage()

  // First load should retrieve the key AND immediately migrate it to encrypted V2 in storage
  const loadedKey = await keyStorage.loadContentKey(messageRef, ns)
  assert.deepStrictEqual(loadedKey, rawContentKey, 'Legacy key must be loaded successfully')

  // Inspect storage to verify migration occurred at-rest
  const migratedRecord = await idbGet(STORE_CONTENT_KEYS, storeKey)
  assert.strictEqual(typeof migratedRecord, 'object', 'Migrated record must be an object')
  assert.strictEqual(migratedRecord.__encrypted, true, 'Migrated record must be marked encrypted')
  assert.strictEqual(migratedRecord.version, 2, 'Migrated record must be V2')
  assert.notStrictEqual(migratedRecord, legacyBase64, 'Raw Base64 string must no longer exist in storage')

  // Second load must decrypt the newly migrated record cleanly
  const secondLoad = await keyStorage.loadContentKey(messageRef, ns)
  assert.deepStrictEqual(secondLoad, rawContentKey, 'Migrated key must load cleanly on subsequent access')
})

// ─────────────────────────────────────────────────────────────────────────────
// P0.3 Regression Tests: Device Wrapping-Key Persistence & Durability
// ─────────────────────────────────────────────────────────────────────────────

test('P0.3: Device wrapping key is persisted to IndexedDB as non-exportable CryptoKey', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const keyStorage = new KeyStorage()
  const ns = 'user-durability-test'

  const wrapKey = await keyStorage.getOrCreateDeviceWrapKeyV2(ns)
  assert.ok(wrapKey, 'Wrapping key must be generated')
  assert.strictEqual(wrapKey.type, 'secret', 'Wrapping key must be a secret key')
  assert.strictEqual(wrapKey.extractable, false, 'Wrapping key must be non-exportable')

  // Attempting to export raw key bytes MUST fail
  await assert.rejects(
    async () => {
      await crypto.subtle.exportKey('raw', wrapKey)
    },
    /InvalidAccessError|key is not extractable|OperationError/
  )

  // Key must be persisted in IndexedDB under the namespace slot
  const wrapKeySlot = `${ns}:device_wrap_key_v2`
  const storedWrapKey = await idbGet(STORE_IDENTITIES, wrapKeySlot)
  assert.ok(storedWrapKey, 'Wrapping key must be persisted in IndexedDB')
  assert.strictEqual(storedWrapKey.extractable, false, 'Persisted key must remain non-exportable')
})

test('P0.3: Simulated application reload recovers identity via persisted wrapping key', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const ns = 'user-reload-sim'
  const originalIdentity = generateValidIdentity()

  // Session 1: Save identity
  const session1Storage = new KeyStorage()
  await session1Storage.saveIdentity(originalIdentity, ns)

  // Verify stored records in IndexedDB
  const identityRecord = await idbGet(STORE_IDENTITIES, `${ns}:identity`)
  assert.ok(identityRecord.__encrypted, 'Identity must be encrypted in IndexedDB')

  // Session 2: Fresh KeyStorage instance simulating browser restart (in-memory cache empty)
  const session2Storage = new KeyStorage()
  session2Storage.clearInMemoryState()

  const loadedIdentity = await session2Storage.loadIdentity(ns)
  assert.ok(loadedIdentity, 'Identity must be recovered across session reload')
  assert.strictEqual(loadedIdentity.x25519.publicKey, originalIdentity.x25519.publicKey)
  assert.strictEqual(loadedIdentity.x25519.privateKey, originalIdentity.x25519.privateKey)
  assert.strictEqual(loadedIdentity.ed25519.publicKey, originalIdentity.ed25519.publicKey)
  assert.strictEqual(loadedIdentity.ed25519.privateKey, originalIdentity.ed25519.privateKey)
  assert.strictEqual(loadedIdentity.signedPrekey.publicKey, originalIdentity.signedPrekey.publicKey)
})

test('P0.3: Failed storage write rejects fail-closed and preserves legacy keys', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage
  globalThis.indexedDB = null // Disable IndexedDB to trigger persistence failure

  const ns = 'user-fail-closed'
  const identity = generateValidIdentity()

  // Seed legacy keys in localStorage
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_pub`, identity.x25519.publicKey)
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_priv`, identity.x25519.privateKey)
  storage.setItem(`veza_e2ee_identity_${ns}_ed25519_pub`, identity.ed25519.publicKey)
  storage.setItem(`veza_e2ee_identity_${ns}_ed25519_priv`, identity.ed25519.privateKey)

  const storageMgr = new KeyStorage()
  await assert.rejects(
    async () => {
      await storageMgr.saveIdentity(identity, ns)
    },
    /Device key persistence failure/
  )

  // Legacy keys must NOT have been purged
  assert.strictEqual(storage.getItem(`veza_e2ee_identity_${ns}_x25519_priv`), identity.x25519.privateKey)
  assert.strictEqual(storage.getItem(`veza_e2ee_identity_${ns}_ed25519_priv`), identity.ed25519.privateKey)
})
