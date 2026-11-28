/**
 * VEZA Cryptographic Identity & OTPK Migration Isolation Regression Tests
 *
 * Verifies Finding B Remediation:
 * 1. An unauthenticated or newly logged in user (User B) NEVER inherits an unowned legacy global identity.
 * 2. If ownership is unverified or missing (`veza_legacy_identity_owner_id !== ns`), `getIdentity()` returns null.
 * 3. Only when ownership is proven (`veza_legacy_identity_owner_id === ns`) does migration succeed.
 * 4. After verified migration, all legacy global identity records and markers are completely purged.
 * 5. Legacy global OTPKs are never imported by another user without proven ownership.
 */

import { test } from 'node:test'
import assert from 'node:assert'
import { KeyStorage, bytesToBase64 } from '../src/services/crypto/keyStorage.ts'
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
    if (!stores.has(name)) stores.set(name, new Map())
    return stores.get(name)
  }
  return {
    open: () => {
      const db = {
        objectStoreNames: {
          contains: () => true,
        },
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
            }),
          }
        },
      }
      const req = {
        onsuccess: null,
        onerror: null,
        onupgradeneeded: null,
        result: db,
      }
      queueMicrotask(() => {
        if (req.onupgradeneeded) req.onupgradeneeded()
        if (req.onsuccess) req.onsuccess()
      })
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
  const spkSig = ed25519.sign(spkPub, edPriv)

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
      signature: bytesToBase64(spkSig),
    },
  }
}

test('Finding B - Scenario 1: User B cannot adopt unowned legacy global identity', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const keyStorage = new KeyStorage()
  const legacyGlobalIdentity = generateValidIdentity()

  // Simulate an old global identity left behind in IndexedDB STORE_IDENTITIES ('device_identity')
  const identitiesStore = idb._stores.get('identities') || new Map()
  idb._stores.set('identities', identitiesStore)
  identitiesStore.set('device_identity', legacyGlobalIdentity)

  // User B logs in without any previous identity and NO ownership marker
  const userBIdentity = await keyStorage.loadIdentity('usr_bob_456')

  // Assertion: User B must NOT adopt the unowned legacy global identity!
  assert.strictEqual(userBIdentity, null, 'User B must not adopt unowned legacy global identity!')
  assert.strictEqual(identitiesStore.has('usr_bob_456:identity'), false)
})

test('Finding B - Scenario 2: User A with proven ownership migrates identity and purges global legacy records', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const keyStorage = new KeyStorage()
  const legacyGlobalIdentity = generateValidIdentity()

  const identitiesStore = idb._stores.get('identities') || new Map()
  idb._stores.set('identities', identitiesStore)
  identitiesStore.set('device_identity', legacyGlobalIdentity)

  // Proven ownership marker explicitly attributes legacy identity to Alice
  storage.setItem('veza_legacy_identity_owner_id', 'usr_alice_123')
  storage.setItem('veza_e2ee_identity_enc_global', JSON.stringify({ __encrypted: true }))

  // User A signs in
  const userAIdentity = await keyStorage.loadIdentity('usr_alice_123')

  // Assertion 1: Alice successfully migrates and receives the identity
  assert.ok(userAIdentity, 'Alice must successfully migrate her verified identity')
  assert.strictEqual(userAIdentity.x25519.publicKey, legacyGlobalIdentity.x25519.publicKey)

  // Assertion 2: Legacy global records and ownership markers are purged immediately
  assert.strictEqual(identitiesStore.has('device_identity'), false, 'device_identity must be purged after migration')
  assert.strictEqual(storage.getItem('veza_legacy_identity_owner_id'), null, 'ownership marker must be purged')
  assert.strictEqual(storage.getItem('veza_e2ee_identity_enc_global'), null, 'global enc mirror must be purged')

  // Assertion 3: A subsequent login by User B still gets null
  const userBIdentity = await keyStorage.loadIdentity('usr_bob_456')
  assert.strictEqual(userBIdentity, null, 'User B still cannot access any identity')
})

test('Finding B - Scenario 3: Global OTPKs are not imported by unauthorized accounts', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const keyStorage = new KeyStorage()

  // Put a global otpk store in IndexedDB
  const otpkStore = idb._stores.get('otpks') || new Map()
  idb._stores.set('otpks', otpkStore)
  otpkStore.set('global:otpk_store', { 'otpk_1': 'priv_key_1', 'otpk_2': 'priv_key_2' })

  // User B logs in without ownership marker
  const bobOtpks = await keyStorage.loadOtpkStore('usr_bob_456')

  // Assertion: Bob receives empty store, global OTPKs are NOT imported
  assert.deepStrictEqual(bobOtpks, {})
  assert.strictEqual(otpkStore.has('usr_bob_456:otpk_store'), false)
})

test('Finding B - Scenario 4: Compromised or manipulated localStorage owner ID cannot hijack another account\'s legacy identity', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const keyStorage = new KeyStorage()
  const userAId = 'usr_alice_123'
  const userBId = 'usr_bob_456'

  // 1. User A creates legacy identity bound to user A
  const identityA = generateValidIdentity()
  const identitiesStore = idb._stores.get('identities') || new Map()
  idb._stores.set('identities', identitiesStore)
  identitiesStore.set('device_identity', { ...identityA, ownerUserId: userAId })
  identitiesStore.set('legacy:owner_binding', userAId)

  // 2. User A logs out
  keyStorage.clearInMemoryState()

  // 3. User B logs in
  // 4. An attacker or shared-device user manipulates localStorage to claim User B is the owner
  storage.setItem('veza_legacy_identity_owner_id', userBId)

  // 5. User B attempts legacy migration
  const userBIdentity = await keyStorage.loadIdentity(userBId)

  // User B's migration MUST fail closed because immutable IndexedDB binding and sealed ownerUserId belong to User A!
  assert.strictEqual(userBIdentity, null, 'User B must be rejected even with manipulated localStorage!')
  assert.strictEqual(identitiesStore.has(`${userBId}:identity`), false, 'User B must not have User A\'s identity stored')

  // 6. User A logs in again
  const userARecovered = await keyStorage.loadIdentity(userAId)
  assert.ok(userARecovered, 'User A must successfully recover identity')
  assert.strictEqual(userARecovered.x25519.publicKey, identityA.x25519.publicKey)
  assert.strictEqual(userARecovered.ed25519.publicKey, identityA.ed25519.publicKey)
})
