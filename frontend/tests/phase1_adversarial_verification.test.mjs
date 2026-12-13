/**
 * VEZA Phase 1 Independent Remediation Verification: Adversarial Test Suite
 *
 * Exhaustively tests failure modes and adversarial scenarios for P0.1, P0.2, and P0.3:
 *   1. IndexedDB unavailable (fail-closed)
 *   2. Quota exceeded (fail-closed, legacy keys preserved)
 *   3. Transaction aborted (fail-closed)
 *   4. Read-back decryption mismatch (tampered ciphertext fails closed)
 *   5. Encryption exception (never writes plaintext)
 *   6. Concurrent writes (isolation & durability)
 *   7. Concurrent legacy migrations (idempotent, no corruption)
 *   8. Malformed records (fail closed, return null)
 *   9. Account switching (namespace isolation)
 *  10. Browser reload simulation (durability via persisted wrapping key)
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

function createMockIndexedDB(options = {}) {
  const stores = new Map()
  const getStore = (name) => {
    const key = Array.isArray(name) ? name[0] : name
    if (!stores.has(key)) stores.set(key, new Map())
    return stores.get(key)
  }

  return {
    open: () => {
      if (options.openFails) {
        const req = { onsuccess: null, onerror: null, error: new Error('DatabaseOpenError') }
        queueMicrotask(() => req.onerror && req.onerror())
        return req
      }

      const db = {
        objectStoreNames: { contains: () => true },
        createObjectStore: () => {},
        transaction: (storeName) => {
          const map = getStore(storeName)
          return {
            objectStore: () => ({
              get: (k) => {
                if (options.getFails) {
                  const req = { onsuccess: null, onerror: null, error: new Error('GetFailed') }
                  queueMicrotask(() => req.onerror && req.onerror())
                  return req
                }
                const req = { onsuccess: null, onerror: null, result: map.get(k) ?? null }
                queueMicrotask(() => req.onsuccess && req.onsuccess())
                return req
              },
              put: (v, k) => {
                if (options.quotaExceeded) {
                  const req = { onsuccess: null, onerror: null, error: new DOMException('QuotaExceededError', 'QuotaExceededError') }
                  queueMicrotask(() => req.onerror && req.onerror())
                  return req
                }
                if (options.putFails) {
                  const req = { onsuccess: null, onerror: null, error: new Error('PutFailed') }
                  queueMicrotask(() => req.onerror && req.onerror())
                  return req
                }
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

// ─── 1. IndexedDB Unavailable ────────────────────────────────────────────────

test('Adversarial 1: IndexedDB unavailable fails closed without exposing raw keys', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage
  globalThis.indexedDB = null

  const keyStorage = new KeyStorage()
  const ns = 'user-adv-noidb'
  const identity = generateValidIdentity()

  // Seed legacy keys in localStorage
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_priv`, identity.x25519.privateKey)

  await assert.rejects(
    async () => {
      await keyStorage.saveIdentity(identity, ns)
    },
    /Device key persistence failure/
  )

  // Legacy key must remain intact
  assert.strictEqual(storage.getItem(`veza_e2ee_identity_${ns}_x25519_priv`), identity.x25519.privateKey)

  // Content key save must also fail closed
  await assert.rejects(
    async () => {
      await keyStorage.saveContentKey('msg-1', crypto.getRandomValues(new Uint8Array(32)), ns)
    },
    /Device key persistence failure/
  )
})

// ─── 2. Quota Exceeded ───────────────────────────────────────────────────────

test('Adversarial 2: Storage quota exceeded rejects persistence and preserves legacy keys', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB({ quotaExceeded: true })
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const keyStorage = new KeyStorage()
  const ns = 'user-adv-quota'
  const identity = generateValidIdentity()

  // Seed legacy key in localStorage
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_priv`, identity.x25519.privateKey)

  await assert.rejects(
    async () => {
      await keyStorage.saveIdentity(identity, ns)
    },
    /Device key persistence failure/
  )

  // Legacy keys must NOT have been purged
  assert.strictEqual(storage.getItem(`veza_e2ee_identity_${ns}_x25519_priv`), identity.x25519.privateKey)

  // Content key save must fail closed without writing raw Base64
  await assert.rejects(
    async () => {
      await keyStorage.saveContentKey('msg-quota', crypto.getRandomValues(new Uint8Array(32)), ns)
    },
    /Device key persistence failure|Content key persistence failure/
  )
})

// ─── 3. Transaction Aborted / Put Failed ──────────────────────────────────────

test('Adversarial 3: Write transaction failure propagates error and fails closed', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB({ putFails: true })
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const keyStorage = new KeyStorage()
  const ns = 'user-adv-txabort'

  await assert.rejects(
    async () => {
      await keyStorage.getOrCreateDeviceWrapKeyV2(ns)
    },
    /Device key persistence failure/
  )
})

// ─── 4. Read-Back Decryption Mismatch (Tampered Ciphertext) ───────────────────

test('Adversarial 4: Read-back decryption mismatch rejects and preserves legacy keys', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const ns = 'user-adv-tamper'
  const identity = generateValidIdentity()

  // Seed legacy key
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_priv`, identity.x25519.privateKey)

  const keyStorage = new KeyStorage()

  // Ensure store exists before monkey-patching
  await idbSet(STORE_IDENTITIES, `${ns}:init`, { init: true })
  const realStore = idb._stores.get(STORE_IDENTITIES)
  const originalSet = realStore.set.bind(realStore)
  realStore.set = (k, v) => {
    if (k === `${ns}:identity`) {
      // Corrupt the ciphertext bytes
      const corrupted = { ...v, ciphertext: bytesToBase64(crypto.getRandomValues(new Uint8Array(64))) }
      return originalSet(k, corrupted)
    }
    return originalSet(k, v)
  }

  await assert.rejects(
    async () => {
      await keyStorage.saveIdentity(identity, ns)
    },
    /Identity write verification failed/
  )

  // Legacy key must remain intact
  assert.strictEqual(storage.getItem(`veza_e2ee_identity_${ns}_x25519_priv`), identity.x25519.privateKey)
})

// ─── 5. Encryption Exception Never Writes Plaintext ──────────────────────────

test('Adversarial 5: Encryption failure rejects and never writes plaintext', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const keyStorage = new KeyStorage()
  const ns = 'user-adv-encfail'
  const messageRef = 'msg-enc-fail-test'
  const rawKey = crypto.getRandomValues(new Uint8Array(32))

  // Monkey-patch encryptPayloadV2 to simulate WebCrypto failure
  const originalEncrypt = keyStorage['encryptPayloadV2'].bind(keyStorage)
  keyStorage['encryptPayloadV2'] = async () => {
    throw new Error('WebCryptoOperationError: hardware failure')
  }

  await assert.rejects(
    async () => {
      await keyStorage.saveContentKey(messageRef, rawKey, ns)
    },
    /WebCryptoOperationError/
  )

  // Storage must NOT contain the raw key or any Base64 entry
  const stored = await idbGet(STORE_CONTENT_KEYS, `${ns}:${messageRef}`)
  assert.strictEqual(stored, null, 'No plaintext key must be stored after encryption failure')

  // Restore encryptPayloadV2
  keyStorage['encryptPayloadV2'] = originalEncrypt
})

// ─── 6. Concurrent Writes Isolation ──────────────────────────────────────────

test('Adversarial 6: Concurrent identity and content-key writes succeed without corruption', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const keyStorage = new KeyStorage()
  const userA = 'user-adv-conc-a'
  const userB = 'user-adv-conc-b'
  const idA = generateValidIdentity()
  const idB = generateValidIdentity()
  const keyA = crypto.getRandomValues(new Uint8Array(32))
  const keyB = crypto.getRandomValues(new Uint8Array(32))

  // Execute concurrent saves for two different users
  await Promise.all([
    keyStorage.saveIdentity(idA, userA),
    keyStorage.saveIdentity(idB, userB),
    keyStorage.saveContentKey('msg-a', keyA, userA),
    keyStorage.saveContentKey('msg-b', keyB, userB),
  ])

  // Verify User A records
  const loadedA = await keyStorage.loadIdentity(userA)
  assert.strictEqual(loadedA.x25519.publicKey, idA.x25519.publicKey)
  const loadedKeyA = await keyStorage.loadContentKey('msg-a', userA)
  assert.deepStrictEqual(loadedKeyA, keyA)

  // Verify User B records
  const loadedB = await keyStorage.loadIdentity(userB)
  assert.strictEqual(loadedB.x25519.publicKey, idB.x25519.publicKey)
  const loadedKeyB = await keyStorage.loadContentKey('msg-b', userB)
  assert.deepStrictEqual(loadedKeyB, keyB)
})

// ─── 7. Concurrent Legacy Migrations ─────────────────────────────────────────

test('Adversarial 7: Concurrent legacy migrations are idempotent and do not corrupt data', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const ns = 'user-adv-mig-conc'
  const msgRef = 'msg-conc-legacy'
  const storeKey = `${ns}:${msgRef}`
  const rawKey = crypto.getRandomValues(new Uint8Array(32))
  const legacyB64 = bytesToBase64(rawKey)

  // Seed legacy unencrypted Base64 key
  await idbSet(STORE_CONTENT_KEYS, storeKey, legacyB64)

  const keyStorage = new KeyStorage()

  // Trigger 5 concurrent reads on the unmigrated key
  const results = await Promise.all([
    keyStorage.loadContentKey(msgRef, ns),
    keyStorage.loadContentKey(msgRef, ns),
    keyStorage.loadContentKey(msgRef, ns),
    keyStorage.loadContentKey(msgRef, ns),
    keyStorage.loadContentKey(msgRef, ns),
  ])

  // All 5 must have recovered the exact raw key
  for (const res of results) {
    assert.deepStrictEqual(res, rawKey)
  }

  // The record in storage must now be an encrypted V2 record
  const finalRecord = await idbGet(STORE_CONTENT_KEYS, storeKey)
  assert.strictEqual(finalRecord.__encrypted, true)
  assert.strictEqual(finalRecord.version, 2)
  assert.notStrictEqual(finalRecord, legacyB64)
})

// ─── 8. Malformed Records Fail Closed ────────────────────────────────────────

test('Adversarial 8: Malformed records fail closed with null instead of crashing or leaking', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const keyStorage = new KeyStorage()
  const ns = 'user-adv-malformed'

  // Insert malformed records
  await idbSet(STORE_CONTENT_KEYS, `${ns}:bad-json`, { __encrypted: true, version: 2, ciphertext: 'invalid-base64!', iv: 'short' })
  await idbSet(STORE_CONTENT_KEYS, `${ns}:corrupt-number`, 12345678)
  await idbSet(STORE_CONTENT_KEYS, `${ns}:bad-legacy-base64`, 'not-valid-base64???')

  // All must return null (fail-closed)
  assert.strictEqual(await keyStorage.loadContentKey('bad-json', ns), null)
  assert.strictEqual(await keyStorage.loadContentKey('corrupt-number', ns), null)
  assert.strictEqual(await keyStorage.loadContentKey('bad-legacy-base64', ns), null)
  assert.strictEqual(await keyStorage.loadContentKey('non-existent-msg', ns), null)
})

// ─── 9. Account Switching & Namespace Isolation ──────────────────────────────

test('Adversarial 9: Account switching isolates identities and prevents cross-user leakage', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const keyStorage = new KeyStorage()
  const user1 = 'alice-acct'
  const user2 = 'bob-acct'
  const id1 = generateValidIdentity()
  const id2 = generateValidIdentity()

  // Save Alice
  keyStorage.setCurrentUserId(user1)
  await keyStorage.saveIdentity(id1)

  // Switch to Bob
  keyStorage.setCurrentUserId(user2)
  await keyStorage.saveIdentity(id2)

  // Bob's context cannot load Alice's identity
  const bobLoaded = await keyStorage.loadIdentity(user2)
  assert.strictEqual(bobLoaded.x25519.publicKey, id2.x25519.publicKey)
  assert.notStrictEqual(bobLoaded.x25519.publicKey, id1.x25519.publicKey)

  // Switch back to Alice
  keyStorage.setCurrentUserId(user1)
  const aliceLoaded = await keyStorage.loadIdentity(user1)
  assert.strictEqual(aliceLoaded.x25519.publicKey, id1.x25519.publicKey)
})

// ─── 10. Browser Reload Simulation ───────────────────────────────────────────

test('Adversarial 10: Browser restart recovers identity and content keys via persisted wrapping key', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage

  const ns = 'user-reload-full'
  const id = generateValidIdentity()
  const contentKey = crypto.getRandomValues(new Uint8Array(32))
  const msgRef = 'msg-reload-10'

  // Pre-reload session: Save identity and content key
  const session1 = new KeyStorage()
  await session1.saveIdentity(id, ns)
  await session1.saveContentKey(msgRef, contentKey, ns)

  // SIMULATE BROWSER RESTART:
  // Wipe all in-memory instances and caches
  session1.clearInMemoryState()

  // Fresh session instance
  const session2 = new KeyStorage()
  session2.clearInMemoryState()

  // Identity and content key must both load and decrypt cleanly
  const loadedId = await session2.loadIdentity(ns)
  assert.ok(loadedId, 'Identity must be recoverable after restart')
  assert.strictEqual(loadedId.x25519.publicKey, id.x25519.publicKey)
  assert.strictEqual(loadedId.x25519.privateKey, id.x25519.privateKey)

  const loadedContentKey = await session2.loadContentKey(msgRef, ns)
  assert.ok(loadedContentKey, 'Content key must be recoverable after restart')
  assert.deepStrictEqual(loadedContentKey, contentKey)
})
