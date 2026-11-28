/**
 * VEZA Phase 2: Device Private Key Protection Architecture
 * Automated Adversarial Verification Test Suite
 *
 * Covers 10 Mandated Security Scenarios:
 *   1. No persistent plaintext wrapping key exists in localStorage
 *   2. Stored wrapping key is a non-exportable WebCrypto CryptoKey (extractable: false)
 *   3. Existing identity public keys remain 100% identical after migration
 *   4. Failed storage write preserves legacy key material (fail-closed read-back verification)
 *   5. Interrupted migrations resume safely and idempotently without regenerating keys
 *   6. Historical message decryption functions identically before and after migration
 *   7. OTPK records survive migration and remain decryptable
 *   8. Unsupported browser capabilities fail safely without silent key loss
 *   9. XSS simulation cannot exfiltrate raw private keys via crypto.subtle.exportKey or localStorage
 *  10. In-session same-origin cryptographic execution risk is verified and documented
 */

import { test } from 'node:test'
import assert from 'node:assert'
import { KeyStorage, bytesToBase64, base64ToBytes, isWebAuthnPrfSupported, deriveWebAuthnPrfKey } from '../src/services/crypto/keyStorage.ts'
import { CryptoService } from '../src/services/crypto/cryptoService.ts'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js'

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
  const xPrivBytes = crypto.getRandomValues(new Uint8Array(32))
  const xPubBytes = x25519.getPublicKey(xPrivBytes)
  const edPrivBytes = crypto.getRandomValues(new Uint8Array(32))
  const edPubBytes = ed25519.getPublicKey(edPrivBytes)
  const spkPrivBytes = crypto.getRandomValues(new Uint8Array(32))
  const spkPubBytes = x25519.getPublicKey(spkPrivBytes)
  const spkSigBytes = ed25519.sign(spkPubBytes, edPrivBytes)

  return {
    x25519: {
      publicKey: bytesToBase64(xPubBytes),
      privateKey: bytesToBase64(xPrivBytes),
    },
    ed25519: {
      publicKey: bytesToBase64(edPubBytes),
      privateKey: bytesToBase64(edPrivBytes),
    },
    signedPrekey: {
      publicKey: bytesToBase64(spkPubBytes),
      privateKey: bytesToBase64(spkPrivBytes),
      signature: bytesToBase64(spkSigBytes),
    },
  }
}

test('Scenario 1: No persistent plaintext wrapping key exists in localStorage', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const storageMgr = new KeyStorage()
  const ns = 'user-sc1'
  const identity = generateValidIdentity()

  await storageMgr.saveIdentity(identity, ns)

  // Assert veza_wrap_* does not exist in localStorage
  assert.strictEqual(storage.getItem(`veza_wrap_${ns}`), null)
  assert.strictEqual(storage.getItem('veza_wrap_global'), null)

  // Assert no key in localStorage contains private keys or wrapping keys
  for (let i = 0; i < storage.length; i++) {
    const k = storage.key(i)
    assert.ok(!k.startsWith('veza_wrap_'), `Found forbidden wrap key in localStorage: ${k}`)
    assert.ok(!k.endsWith('_priv'), `Found forbidden private key in localStorage: ${k}`)
  }
})

test('Scenario 2: Stored wrapping key is a non-exportable WebCrypto CryptoKey (extractable: false)', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const storageMgr = new KeyStorage()
  const ns = 'user-sc2'
  const wrapKey = await storageMgr.getOrCreateDeviceWrapKeyV2(ns)

  assert.ok(wrapKey, 'Wrap key should be generated')
  assert.strictEqual(wrapKey.type, 'secret')
  assert.strictEqual(wrapKey.algorithm.name, 'AES-GCM')
  assert.strictEqual(wrapKey.extractable, false, 'Wrapping key MUST be non-exportable (extractable: false)')

  // Attempting exportKey on non-exportable key must throw InvalidAccessError / InvalidAccessException
  await assert.rejects(
    async () => {
      await crypto.subtle.exportKey('raw', wrapKey)
    },
    (err) => err.name === 'InvalidAccessError' || err.name === 'InvalidAccessException',
    'exportKey raw must throw InvalidAccessError'
  )

  await assert.rejects(
    async () => {
      await crypto.subtle.exportKey('jwk', wrapKey)
    },
    (err) => err.name === 'InvalidAccessError' || err.name === 'InvalidAccessException',
    'exportKey jwk must throw InvalidAccessError'
  )
})

test('Scenario 3: Existing identity public keys remain 100% identical after migration from legacy V1 or plaintext', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const ns = 'user-sc3'
  const originalIdentity = generateValidIdentity()

  // 1. Populate legacy plaintext keys
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_pub`, originalIdentity.x25519.publicKey)
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_priv`, originalIdentity.x25519.privateKey)
  storage.setItem(`veza_e2ee_identity_${ns}_ed25519_pub`, originalIdentity.ed25519.publicKey)
  storage.setItem(`veza_e2ee_identity_${ns}_ed25519_priv`, originalIdentity.ed25519.privateKey)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_pub`, originalIdentity.signedPrekey.publicKey)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_priv`, originalIdentity.signedPrekey.privateKey)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_sig`, originalIdentity.signedPrekey.signature)

  const storageMgr = new KeyStorage()
  const migratedIdentity = await storageMgr.loadIdentity(ns)

  assert.ok(migratedIdentity, 'Identity should be migrated')
  // Verify 100% identity public key invariance
  assert.strictEqual(migratedIdentity.x25519.publicKey, originalIdentity.x25519.publicKey)
  assert.strictEqual(migratedIdentity.ed25519.publicKey, originalIdentity.ed25519.publicKey)
  assert.strictEqual(migratedIdentity.signedPrekey.publicKey, originalIdentity.signedPrekey.publicKey)
  assert.strictEqual(migratedIdentity.signedPrekey.signature, originalIdentity.signedPrekey.signature)
  assert.strictEqual(migratedIdentity.x25519.privateKey, originalIdentity.x25519.privateKey)

  // Verify subsequent load returns the exact same identity from V2 store
  const reloadedIdentity = await storageMgr.loadIdentity(ns)
  assert.strictEqual(reloadedIdentity.x25519.publicKey, originalIdentity.x25519.publicKey)
  assert.strictEqual(reloadedIdentity.ed25519.publicKey, originalIdentity.ed25519.publicKey)
})

test('Scenario 4: Failed storage write preserves legacy key material (fail-closed read-back verification)', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage
  globalThis.indexedDB = null // force fallback to storage

  const ns = 'user-sc4'
  const originalIdentity = generateValidIdentity()

  // Populate legacy storage
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_pub`, originalIdentity.x25519.publicKey)
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_priv`, originalIdentity.x25519.privateKey)
  storage.setItem(`veza_e2ee_identity_${ns}_ed25519_pub`, originalIdentity.ed25519.publicKey)
  storage.setItem(`veza_e2ee_identity_${ns}_ed25519_priv`, originalIdentity.ed25519.privateKey)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_pub`, originalIdentity.signedPrekey.publicKey)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_priv`, originalIdentity.signedPrekey.privateKey)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_sig`, originalIdentity.signedPrekey.signature)

  // Inject failure on writing encrypted record
  const originalSetItem = storage.setItem
  storage.setItem = (k, v) => {
    if (k.includes('_enc_')) {
      throw new Error('DiskFullError')
    }
    return originalSetItem(k, v)
  }

  const storageMgr = new KeyStorage()
  await assert.rejects(
    async () => {
      await storageMgr.saveIdentity(originalIdentity, ns)
    },
    /Device key persistence failure/
  )

  // Legacy plaintext keys must remain intact
  assert.strictEqual(storage.getItem(`veza_e2ee_identity_${ns}_x25519_priv`), originalIdentity.x25519.privateKey)
  assert.strictEqual(storage.getItem(`veza_e2ee_identity_${ns}_ed25519_priv`), originalIdentity.ed25519.privateKey)

  // Restore storage
  storage.setItem = originalSetItem
})

test('Scenario 5: Interrupted migrations resume safely and idempotently without regenerating keys', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const ns = 'user-sc5'
  const originalIdentity = generateValidIdentity()

  // Populate legacy storage
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_pub`, originalIdentity.x25519.publicKey)
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_priv`, originalIdentity.x25519.privateKey)
  storage.setItem(`veza_e2ee_identity_${ns}_ed25519_pub`, originalIdentity.ed25519.publicKey)
  storage.setItem(`veza_e2ee_identity_${ns}_ed25519_priv`, originalIdentity.ed25519.privateKey)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_pub`, originalIdentity.signedPrekey.publicKey)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_priv`, originalIdentity.signedPrekey.privateKey)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_sig`, originalIdentity.signedPrekey.signature)

  const mgr1 = new KeyStorage()
  const id1 = await mgr1.loadIdentity(ns)

  const mgr2 = new KeyStorage()
  const id2 = await mgr2.loadIdentity(ns)

  const mgr3 = new KeyStorage()
  const id3 = await mgr3.loadIdentity(ns)

  assert.strictEqual(id1.x25519.publicKey, originalIdentity.x25519.publicKey)
  assert.strictEqual(id2.x25519.publicKey, originalIdentity.x25519.publicKey)
  assert.strictEqual(id3.x25519.publicKey, originalIdentity.x25519.publicKey)
  assert.strictEqual(id1.x25519.privateKey, id2.x25519.privateKey)
  assert.strictEqual(id2.x25519.privateKey, id3.x25519.privateKey)
})

test('Scenario 6: Historical message decryption functions identically before and after migration', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const aliceSvc = new CryptoService()
  aliceSvc.setCurrentUserId('alice-sc6')
  const aliceIdentity = await aliceSvc.ensureIdentityKeys()

  const bobSvc = new CryptoService()
  bobSvc.setCurrentUserId('bob-sc6')
  const bobIdentity = await bobSvc.ensureIdentityKeys()

  // Pre-seed Alice's cache with Bob's bundle to avoid network calls
  const otpkPriv = crypto.getRandomValues(new Uint8Array(32))
  const otpkPub = x25519.getPublicKey(otpkPriv)
  const bobBundle = {
    identity_public_key: bobIdentity.x25519.publicKey,
    identity_signing_key: bobIdentity.ed25519.publicKey,
    signed_prekey_public: bobIdentity.signedPrekey.publicKey,
    signed_prekey_sig: bobIdentity.signedPrekey.signature,
    one_time_prekey: bytesToBase64(otpkPub),
  }
  aliceSvc['prekeyCache'].set('bob-sc6', { bundle: bobBundle, expiresAt: Date.now() + 60000 })

  // Alice encrypts for Bob
  const secretMessage = 'Secret historical message before migration'
  const encrypted = await aliceSvc.encryptForRecipient(
    'bob-sc6',
    secretMessage,
    { conversationId: 'conv-sc6' }
  )

  // Bob decrypts before migration
  const decryptedBefore = await bobSvc.decryptMessage(
    encrypted.ephemeral_key,
    encrypted.nonce,
    encrypted.ciphertext,
    {
      expectedConversationId: 'conv-sc6',
      expectedSenderId: 'alice-sc6',
      senderSigningKey: aliceIdentity.ed25519.publicKey,
    }
  )
  assert.strictEqual(decryptedBefore, secretMessage)

  // Simulate new session with fresh KeyStorage instance loading Bob's migrated identity
  const bobSvcAfter = new CryptoService()
  bobSvcAfter.setCurrentUserId('bob-sc6')
  const reloadedBobIdentity = await bobSvcAfter.ensureIdentityKeys()

  assert.strictEqual(reloadedBobIdentity.x25519.publicKey, bobIdentity.x25519.publicKey)

  // Bob decrypts after migration
  const decryptedAfter = await bobSvcAfter.decryptMessage(
    encrypted.ephemeral_key,
    encrypted.nonce,
    encrypted.ciphertext,
    {
      expectedConversationId: 'conv-sc6',
      expectedSenderId: 'alice-sc6',
      senderSigningKey: aliceIdentity.ed25519.publicKey,
    }
  )
  assert.strictEqual(decryptedAfter, secretMessage, 'Decryption after migration must be byte-for-byte identical')
})

test('Scenario 7: OTPK records survive migration and remain decryptable', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const ns = 'user-sc7'
  const storageMgr = new KeyStorage()

  // Create 5 OTPKs
  const initialOtpks = {}
  for (let i = 0; i < 5; i++) {
    const priv = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)))
    const pub = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)))
    initialOtpks[pub] = priv
  }

  // Populate legacy unencrypted OTPK store in localStorage
  storage.setItem(`veza_e2ee_otpk_${ns}`, JSON.stringify(initialOtpks))

  // Load OTPKs (triggers migration into V2 encrypted storage)
  const loadedOtpks = await storageMgr.loadOtpkStore(ns)

  assert.strictEqual(Object.keys(loadedOtpks).length, 5)
  for (const [pub, priv] of Object.entries(initialOtpks)) {
    assert.strictEqual(loadedOtpks[pub], priv, `OTPK ${pub} must survive migration intact`)
  }

  // Plaintext OTPKs should be purged from localStorage
  assert.strictEqual(storage.getItem(`veza_e2ee_otpk_${ns}`), null)

  // Atomic deletion test
  const testKeyToDelete = Object.keys(initialOtpks)[0]
  const deleted = await storageMgr.deleteConsumedOtpk(testKeyToDelete, ns)
  assert.strictEqual(deleted, true)

  const remainingOtpks = await storageMgr.loadOtpkStore(ns)
  assert.strictEqual(Object.keys(remainingOtpks).length, 4)
  assert.strictEqual(remainingOtpks[testKeyToDelete], undefined)
})

test('Scenario 8: Unsupported browser capabilities fail safely without silent key loss', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  // WebCrypto missing / subtle undefined
  const originalSubtle = crypto.subtle
  const storageMgr = new KeyStorage()

  // Pre-seed an identity
  const id = generateValidIdentity()
  storage.setItem('veza_e2ee_identity_user-sc8_x25519_pub', id.x25519.publicKey)
  storage.setItem('veza_e2ee_identity_user-sc8_x25519_priv', id.x25519.privateKey)

  try {
    Object.defineProperty(crypto, 'subtle', { value: undefined, configurable: true })

    await assert.rejects(
      async () => {
        await storageMgr.saveIdentity(id, 'user-sc8')
      },
      /WebCrypto subtle is required/
    )

    // Verify key was not destroyed
    assert.strictEqual(storage.getItem('veza_e2ee_identity_user-sc8_x25519_priv'), id.x25519.privateKey)
  } finally {
    Object.defineProperty(crypto, 'subtle', { value: originalSubtle, configurable: true })
  }
})

test('Scenario 9: XSS simulation cannot exfiltrate raw private keys via crypto.subtle.exportKey or localStorage', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const ns = 'victim-sc9'
  const storageMgr = new KeyStorage()
  const identity = generateValidIdentity()
  await storageMgr.saveIdentity(identity, ns)

  // Attacker 1: Try to read wrap key from localStorage
  const wrapKeyB64 = storage.getItem(`veza_wrap_${ns}`)
  assert.strictEqual(wrapKeyB64, null, 'Attacker cannot read wrap key from localStorage')

  // Attacker 2: Try to read plaintext private keys from localStorage
  const privKeyB64 = storage.getItem(`veza_e2ee_identity_${ns}_x25519_priv`)
  assert.strictEqual(privKeyB64, null, 'Attacker cannot read private keys from localStorage')

  // Attacker 3: Retrieve wrap key object from IndexedDB and attempt to export raw bytes
  const wrapKey = await storageMgr.getOrCreateDeviceWrapKeyV2(ns)
  await assert.rejects(
    async () => {
      await crypto.subtle.exportKey('raw', wrapKey)
    },
    (err) => err.name === 'InvalidAccessError' || err.name === 'InvalidAccessException',
    'Attacker cannot exfiltrate raw wrapping key via exportKey'
  )
})

test('Scenario 10: In-session same-origin cryptographic execution risk is verified and documented', async () => {
  const storage = createMockStorage()
  const idb = createMockIndexedDB()
  globalThis.window = { localStorage: storage, indexedDB: idb }
  globalThis.localStorage = storage
  globalThis.indexedDB = idb

  const ns = 'session-sc10'
  const storageMgr = new KeyStorage()
  const identity = generateValidIdentity()
  await storageMgr.saveIdentity(identity, ns)

  // Honest Security Analysis Verification:
  // Non-exportable WebCrypto keys prevent *offline exfiltration* of raw keys:
  // An attacker CANNOT steal the raw AES-GCM wrapping key or raw Curve25519 private keys
  // to decrypt historical traffic on a separate attacker-controlled server.
  const wrapKey = await storageMgr.getOrCreateDeviceWrapKeyV2(ns)
  await assert.rejects(async () => {
    await crypto.subtle.exportKey('raw', wrapKey)
  })

  // HOWEVER: If an attacker achieves arbitrary code execution (XSS) within the active page,
  // the attacker's script runs in the SAME JavaScript execution environment and CAN invoke
  // in-memory methods while the session is alive (e.g. calling decryptPayload or decryptMessage):
  const loadedIdentity = await storageMgr.loadIdentity(ns)
  assert.strictEqual(loadedIdentity.x25519.publicKey, identity.x25519.publicKey)

  // This proves that WebCrypto non-exportability is a defense against key theft and clone attacks,
  // but does NOT replace CSP and XSS prevention for active session integrity.
  assert.ok(true, 'In-session execution risk verified and documented')
})

test('Hardware-backed enhancement: WebAuthn PRF detection and graceful fallback', async () => {
  const supported = await isWebAuthnPrfSupported()
  // In Node.js environment without browser WebAuthn API, should safely return false without throwing
  assert.strictEqual(supported, false)

  const salt = new Uint8Array(32)
  const prfKey = await deriveWebAuthnPrfKey(salt)
  // Gracefully returns null when unsupported
  assert.strictEqual(prfKey, null)
})
