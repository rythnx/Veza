import test from 'node:test'
import assert from 'node:assert'
import { x25519, ed25519 } from '../node_modules/@noble/curves/ed25519.js'
import { xchacha20poly1305 } from '../node_modules/@noble/ciphers/chacha.js'
import { CryptoService, bytesToBase64, base64ToBytes, KeyPinningMismatchError } from '../src/services/crypto/cryptoService.ts'
import { keyStorage } from '../src/services/crypto/keyStorage.ts'
import { tofuPinStore } from '../src/services/crypto/tofuPinStore.ts'

// Mock Storage factory for isolated user sessions (simulating localStorage)
function createMockStorage() {
  const store = new Map()
  return {
    getItem: (key) => store.get(key) || null,
    setItem: (key, val) => store.set(key, String(val)),
    removeItem: (key) => store.delete(key),
    clear: () => store.clear(),
  }
}

// ─── 1. Low-level Cryptographic Primitives ────────────────────────────────────

test('X25519 keypair generation and ECDH shared secret equivalence', () => {
  const alicePriv = crypto.getRandomValues(new Uint8Array(32))
  const alicePub = x25519.getPublicKey(alicePriv)

  const bobPriv = crypto.getRandomValues(new Uint8Array(32))
  const bobPub = x25519.getPublicKey(bobPriv)

  const secretAlice = x25519.getSharedSecret(alicePriv, bobPub)
  const secretBob = x25519.getSharedSecret(bobPriv, alicePub)

  assert.deepStrictEqual(secretAlice, secretBob)
})

test('Ed25519 cryptographic identity signatures and verification', () => {
  const identityPriv = crypto.getRandomValues(new Uint8Array(32))
  const identityPub = ed25519.getPublicKey(identityPriv)

  const signedPrekeyPub = x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))

  // Sign prekey
  const signature = ed25519.sign(signedPrekeyPub, identityPriv)

  // Verify valid signature
  assert.strictEqual(ed25519.verify(signature, signedPrekeyPub, identityPub), true)

  // Tampered prekey must fail verification
  const tamperedPrekey = new Uint8Array(signedPrekeyPub)
  tamperedPrekey[0] ^= 0xff
  assert.strictEqual(ed25519.verify(signature, tamperedPrekey, identityPub), false)

  // Wrong identity key must fail verification
  const wrongPub = ed25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))
  assert.strictEqual(ed25519.verify(signature, signedPrekeyPub, wrongPub), false)
})

test('XChaCha20-Poly1305 AEAD authenticated encryption with 24-byte nonce', () => {
  const key = crypto.getRandomValues(new Uint8Array(32))
  const nonce = crypto.getRandomValues(new Uint8Array(24))
  const plaintext = new TextEncoder().encode('VEZA Luxury Confidential Messaging')

  const cipher = xchacha20poly1305(key, nonce)
  const ciphertext = cipher.encrypt(plaintext)

  const decipher = xchacha20poly1305(key, nonce)
  const decrypted = decipher.decrypt(ciphertext)

  assert.deepStrictEqual(decrypted, plaintext)

  // Tampered ciphertext fails Poly1305 MAC check
  const tampered = new Uint8Array(ciphertext)
  tampered[5] ^= 0x01
  assert.throws(() => decipher.decrypt(tampered))
})

// ─── 2. Dual-Agent E2EE Integration: Alice & Bob ──────────────────────────────

test('Full E2EE integration: Alice encrypts, Bob decrypts, byte-for-byte match', async () => {
  // Shared mock server directory for prekey bundles
  const serverDirectory = new Map()

  // 1. Setup Alice
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const aliceApiMock = {
    post: async (path, body) => {
      if (path === '/crypto/prekeys') {
        serverDirectory.set('alice', { ...body, user_id: 'alice' })
        return {}
      }
      return {}
    },
    get: async (path) => {
      const userId = path.replace('/crypto/prekeys/', '')
      const b = serverDirectory.get(userId)
      if (!b) throw new Error('Not found')
      return b
    },
  }

  const aliceCrypto = new CryptoService(aliceApiMock)
  aliceCrypto.setCurrentUserId('alice')
  const aliceId = await aliceCrypto.ensureIdentityKeys()
  await aliceCrypto.publishPrekeyBundle()

  // 2. Setup Bob
  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  const bobApiMock = {
    post: async (path, body) => {
      if (path === '/crypto/prekeys') {
        serverDirectory.set('bob', { ...body, user_id: 'bob' })
        return {}
      }
      return {}
    },
    get: async (path) => {
      const userId = path.replace('/crypto/prekeys/', '')
      const b = serverDirectory.get(userId)
      if (!b) throw new Error('Not found')
      return b
    },
  }

  const bobCrypto = new CryptoService(bobApiMock)
  bobCrypto.setCurrentUserId('bob')
  const bobId = await bobCrypto.ensureIdentityKeys()
  await bobCrypto.publishPrekeyBundle()

  // 3. Alice retrieves Bob's prekey bundle and encrypts a secret message
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const secretPlaintext = 'Meet me in Zurich at 21:00 UTC. The key is in the vault.'
  const envelope = await aliceCrypto.encryptForRecipient('bob', secretPlaintext, {
    conversationId: 'conv-zurich-1',
  })

  assert.strictEqual(envelope.is_encrypted, true)
  assert.ok(envelope.ciphertext.length > 0)
  assert.ok(envelope.ephemeral_key.length > 0)
  assert.ok(envelope.nonce.length > 0)

  // 4. Bob receives the encrypted envelope and decrypts it with context
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  const bobDecrypted = await bobCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext,
    {
      expectedConversationId: 'conv-zurich-1',
      expectedSenderId: 'alice',
      senderSigningKey: aliceId.ed25519.publicKey,
    }
  )

  assert.strictEqual(bobDecrypted, secretPlaintext)

  // 5. Alice views her own sent message history and decrypts her own message
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const aliceDecryptedSelf = await aliceCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext,
    {
      expectedConversationId: 'conv-zurich-1',
      expectedSenderId: 'alice',
      senderSigningKey: aliceId.ed25519.publicKey,
    }
  )

  assert.strictEqual(aliceDecryptedSelf, secretPlaintext)
})

// ─── 3. Negative Security Tests & Tamper Resistance ───────────────────────────

test('Security invariant: Eve cannot decrypt message with wrong private key', async () => {
  const serverDirectory = new Map()

  // Bob
  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const bobCrypto = new CryptoService({
    post: async (_, body) => {
      serverDirectory.set('bob', { ...body, user_id: 'bob' })
      return {}
    },
    get: async () => serverDirectory.get('bob'),
  })
  await bobCrypto.publishPrekeyBundle()

  // Alice
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => serverDirectory.get('bob'),
  })
  await aliceCrypto.publishPrekeyBundle()

  const secret = 'Top-secret executive strategy payload'
  const envelope = await aliceCrypto.encryptForRecipient('bob', secret)

  // Eve attempts decryption with her own distinct private keys
  const eveStorage = createMockStorage()
  globalThis.window = { localStorage: eveStorage }
  globalThis.localStorage = eveStorage
  const eveCrypto = new CryptoService({ post: async () => ({}), get: async () => ({}) })
  await eveCrypto.ensureIdentityKeys()

  const eveResult = await eveCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext
  )

  // Must fail closed without throwing unhandled crash or leaking plaintext
  assert.strictEqual(eveResult, '[Encrypted message]')
})

test('Security invariant: Tampered ciphertext or nonce fails closed', async () => {
  const serverDirectory = new Map()
  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const bobCrypto = new CryptoService({
    post: async (_, body) => {
      serverDirectory.set('bob', { ...body, user_id: 'bob' })
      return {}
    },
    get: async () => serverDirectory.get('bob'),
  })
  await bobCrypto.publishPrekeyBundle()

  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => serverDirectory.get('bob'),
  })

  const envelope = await aliceCrypto.encryptForRecipient('bob', 'Authentic payload')

  // Switch to Bob
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  // 1. Corrupt ciphertext bytes
  const cipherBytes = base64ToBytes(envelope.ciphertext)
  cipherBytes[10] ^= 0x55
  const tamperedCiphertext = bytesToBase64(cipherBytes)

  const tamperedResult = await bobCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    tamperedCiphertext
  )
  assert.strictEqual(tamperedResult, '[Encrypted message]')

  // 2. Corrupt nonce bytes
  const nonceBytes = base64ToBytes(envelope.nonce)
  nonceBytes[0] ^= 0xaa
  const tamperedNonce = bytesToBase64(nonceBytes)

  const tamperedNonceResult = await bobCrypto.decryptMessage(
    envelope.ephemeral_key,
    tamperedNonce,
    envelope.ciphertext
  )
  assert.strictEqual(tamperedNonceResult, '[Encrypted message]')
})

test('Security invariant: Forged prekey signature is rejected during key agreement', async () => {
  // Attacker presents a bundle where signed_prekey_sig is forged or invalid
  const forgedBundle = {
    user_id: 'mallory',
    identity_public_key: bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    identity_signing_key: bytesToBase64(ed25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    signed_prekey_public: bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    signed_prekey_sig: bytesToBase64(crypto.getRandomValues(new Uint8Array(64))), // random fake signature
  }

  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => forgedBundle,
  })

  // Alice must throw an error refusing to encrypt to an untrusted/forged prekey
  await assert.rejects(
    () => aliceCrypto.encryptForRecipient('mallory', 'Message to mallory'),
    /Cryptographic authentication failed|Prekey signature verification failed/
  )
})

// ─── 4. Encrypted Attachment Round-Trip ────────────────────────────────────────

test('Encrypted attachment round-trip: Alice encrypts, Bob decrypts original file', async () => {
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const aliceCrypto = new CryptoService()

  const bobStorage = createMockStorage()
  const bobCrypto = new CryptoService()

  // Original file bytes (32 KB binary buffer)
  const originalBytes = crypto.getRandomValues(new Uint8Array(1024 * 32))
  const fakeFile = {
    name: 'secret-document.pdf',
    type: 'application/pdf',
    arrayBuffer: async () => originalBytes.buffer,
  }

  // 1. Alice encrypts attachment
  const enc = await aliceCrypto.encryptAttachment(fakeFile)
  assert.ok(enc.encryptedBlob)
  assert.ok(enc.keyBase64)
  assert.ok(enc.nonceBase64)

  const encryptedArrayBuffer = await enc.encryptedBlob.arrayBuffer()
  assert.notDeepStrictEqual(new Uint8Array(encryptedArrayBuffer), originalBytes)

  // 2. Bob decrypts attachment
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  const decryptedBlob = await bobCrypto.decryptAttachment(
    encryptedArrayBuffer,
    enc.keyBase64,
    enc.nonceBase64,
    'application/pdf'
  )

  const decryptedBuffer = await decryptedBlob.arrayBuffer()
  const decryptedBytes = new Uint8Array(decryptedBuffer)

  assert.deepStrictEqual(decryptedBytes, originalBytes)

  // 3. Wrong key fails decryption
  const wrongKey = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)))
  await assert.rejects(
    () => bobCrypto.decryptAttachment(encryptedArrayBuffer, wrongKey, enc.nonceBase64, 'application/pdf')
  )
})

// ─── 5. Safety Number Fingerprint Verification ────────────────────────────────

test('Safety number fingerprint computation is commutative and deterministic', async () => {
  const cryptoSvc = new CryptoService()

  const userA = 'user-uuid-1111'
  const pubA = bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32))))

  const userB = 'user-uuid-2222'
  const pubB = bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32))))

  // Compute from Alice's perspective
  const fingerprintFromAlice = await cryptoSvc.getSafetyNumber(userA, pubA, userB, pubB)

  // Compute from Bob's perspective (reversed parameters)
  const fingerprintFromBob = await cryptoSvc.getSafetyNumber(userB, pubB, userA, pubA)

  assert.strictEqual(fingerprintFromAlice, fingerprintFromBob)
  assert.match(fingerprintFromAlice, /^\d{4} \d{4} \d{4}$/)
})

// ─── 6. Adversarial E2EE Tests ────────────────────────────────────────────────

// Shared helper: build a full Alice→Bob session and return both CryptoService
// instances plus Alice's encryptForRecipient bound to 'bob'.
async function buildAliceBobSession() {
  const serverDirectory = new Map()

  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const bobCrypto = new CryptoService({
    post: async (_, body) => { serverDirectory.set('bob', { ...body, user_id: 'bob' }); return {} },
    get: async (path) => {
      const uid = path.replace('/crypto/prekeys/', '')
      return serverDirectory.get(uid)
    },
  })
  bobCrypto.setCurrentUserId('bob')
  const bobId = await bobCrypto.ensureIdentityKeys()
  await bobCrypto.publishPrekeyBundle()

  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const aliceCrypto = new CryptoService({
    post: async (_, body) => { serverDirectory.set('alice', { ...body, user_id: 'alice' }); return {} },
    get: async (path) => {
      const uid = path.replace('/crypto/prekeys/', '')
      return serverDirectory.get(uid)
    },
  })
  aliceCrypto.setCurrentUserId('alice')
  const aliceId = await aliceCrypto.ensureIdentityKeys()
  await aliceCrypto.publishPrekeyBundle()

  return { aliceStorage, aliceCrypto, bobStorage, bobCrypto, aliceId, bobId }
}

test('Adversarial: empty string round-trip encrypts and decrypts to ""', async () => {
  const { aliceStorage, aliceCrypto, bobStorage, bobCrypto, aliceId } = await buildAliceBobSession()

  // Alice encrypts an empty message
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const envelope = await aliceCrypto.encryptForRecipient('bob', '', { conversationId: 'conv-empty' })

  assert.strictEqual(envelope.is_encrypted, true)

  // Bob decrypts — must recover the empty string exactly
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const decrypted = await bobCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext,
    {
      expectedConversationId: 'conv-empty',
      expectedSenderId: 'alice',
      senderSigningKey: aliceId.ed25519.publicKey,
    }
  )
  assert.strictEqual(decrypted, '')
})

test('Adversarial: unicode/emoji string round-trip is byte-for-byte exact', async () => {
  const { aliceStorage, aliceCrypto, bobStorage, bobCrypto, aliceId } = await buildAliceBobSession()

  const unicodePlaintext = 'Hello 🔐 こんにちは 안녕'

  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const envelope = await aliceCrypto.encryptForRecipient('bob', unicodePlaintext, { conversationId: 'conv-unicode' })

  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const decrypted = await bobCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext,
    {
      expectedConversationId: 'conv-unicode',
      expectedSenderId: 'alice',
      senderSigningKey: aliceId.ed25519.publicKey,
    }
  )
  assert.strictEqual(decrypted, unicodePlaintext)
})

test('Adversarial: truncated ciphertext fails closed (returns sentinel, not plaintext)', async () => {
  const { aliceStorage, aliceCrypto, bobStorage, bobCrypto } = await buildAliceBobSession()

  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const envelope = await aliceCrypto.encryptForRecipient('bob', 'Sensitive payload')

  // Truncate the last 16 bytes of the base64-decoded ciphertext (strips Poly1305 MAC)
  const cipherBytes = base64ToBytes(envelope.ciphertext)
  const truncated = bytesToBase64(cipherBytes.slice(0, Math.max(0, cipherBytes.length - 16)))

  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const result = await bobCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    truncated
  )

  // Must fail closed: either the sentinel string or '' — NEVER the original plaintext
  assert.notStrictEqual(result, 'Sensitive payload',
    'SECURITY: truncated ciphertext must NOT decrypt to original plaintext')
  // Confirm fail-closed sentinel
  assert.strictEqual(result, '[Encrypted message]',
    'Fail-closed: truncated ciphertext must return sentinel string')
})

test('Adversarial: wrong recipient key fails closed (Eve cannot read Bobs message)', async () => {
  const { aliceStorage, aliceCrypto, bobStorage: _bobStorage } = await buildAliceBobSession()

  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const envelope = await aliceCrypto.encryptForRecipient('bob', 'Private message for Bob only')

  // Carol has completely different keys (fresh CryptoService with her own storage)
  const carolStorage = createMockStorage()
  globalThis.window = { localStorage: carolStorage }
  globalThis.localStorage = carolStorage
  const carolCrypto = new CryptoService({ post: async () => ({}), get: async () => ({}) })
  await carolCrypto.ensureIdentityKeys()

  const carolResult = await carolCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext
  )

  assert.notStrictEqual(carolResult, 'Private message for Bob only',
    'SECURITY: wrong key must NOT yield plaintext')
  assert.strictEqual(carolResult, '[Encrypted message]',
    'Fail-closed: wrong recipient key must return sentinel string')
})

test('Adversarial: nonce uniqueness — 50 encryptions of same message produce 50 distinct nonces', async () => {
  const serverDirectory = new Map()

  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const bobCrypto = new CryptoService({
    post: async (_, body) => { serverDirectory.set('bob', { ...body, user_id: 'bob' }); return {} },
    get: async () => serverDirectory.get('bob'),
  })
  await bobCrypto.publishPrekeyBundle()

  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  // Warm the prekey cache with first call, then run 50 encryptions
  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => serverDirectory.get('bob'),
  })
  await aliceCrypto.publishPrekeyBundle()

  const nonces = []
  const ephemeralKeys = []
  for (let i = 0; i < 50; i++) {
    const env = await aliceCrypto.encryptForRecipient('bob', 'Repeated plaintext')
    nonces.push(env.nonce)
    ephemeralKeys.push(env.ephemeral_key)
  }

  const uniqueNonces = new Set(nonces)
  assert.strictEqual(uniqueNonces.size, 50,
    `Nonce uniqueness failure: only ${uniqueNonces.size}/50 nonces are distinct`)

  // Bonus: ephemeral keys should also all be unique (forward secrecy)
  const uniqueEphemeralKeys = new Set(ephemeralKeys)
  assert.strictEqual(uniqueEphemeralKeys.size, 50,
    `Ephemeral key uniqueness failure: only ${uniqueEphemeralKeys.size}/50 ephemeral keys are distinct`)
})

// ─── 6. Security Remediation Regression Tests (Audit v1.0.0.1) ─────────────────

test('missing signing key must be rejected (fail-closed)', async () => {
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  // Server bundle missing identity_signing_key field completely
  const incompleteBundle = {
    user_id: 'bob',
    identity_public_key: bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    signed_prekey_public: bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    signed_prekey_sig: bytesToBase64(crypto.getRandomValues(new Uint8Array(64))),
    // identity_signing_key is missing
  }

  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => incompleteBundle,
  })

  await assert.rejects(
    () => aliceCrypto.encryptForRecipient('bob', 'Secret message'),
    /missing signing key must be rejected \(fail-closed\)/
  )
})

test('Security invariant: Missing signature on prekey must cause verification failure', async () => {
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const noSigBundle = {
    user_id: 'bob',
    identity_public_key: bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    identity_signing_key: bytesToBase64(ed25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    signed_prekey_public: bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    signed_prekey_sig: '', // empty signature
  }

  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => noSigBundle,
  })

  await assert.rejects(
    () => aliceCrypto.encryptForRecipient('bob', 'Secret message'),
    /Prekey bundle missing required signed_prekey_sig/
  )
})

test('Security invariant: Malformed base64 in prekey bundle must cause verification failure', async () => {
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const badBase64Bundle = {
    user_id: 'bob',
    identity_public_key: bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    identity_signing_key: 'not-valid-base64-encoding!@#$%',
    signed_prekey_public: bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    signed_prekey_sig: bytesToBase64(crypto.getRandomValues(new Uint8Array(64))),
  }

  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => badBase64Bundle,
  })

  await assert.rejects(
    () => aliceCrypto.encryptForRecipient('bob', 'Secret message'),
    /Invalid base64/
  )
})

test('Security invariant: Incorrect key and signature lengths must be rejected', async () => {
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  // 20-byte identity signing key instead of 32 bytes
  const badKeyLengthBundle = {
    user_id: 'bob',
    identity_public_key: bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    identity_signing_key: bytesToBase64(new Uint8Array(20)),
    signed_prekey_public: bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))),
    signed_prekey_sig: bytesToBase64(new Uint8Array(64)),
  }

  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => badKeyLengthBundle,
  })

  await assert.rejects(
    () => aliceCrypto.encryptForRecipient('bob', 'Secret message'),
    /identity_signing_key must be exactly 32 bytes/
  )
})

test('TOFU key pinning: detects key substitution and rejects without explicit user confirmation', async () => {
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  // 1. Initial valid bundle from Bob
  const bobPriv = crypto.getRandomValues(new Uint8Array(32))
  const bobPub = x25519.getPublicKey(bobPriv)
  const bobSignPriv = crypto.getRandomValues(new Uint8Array(32))
  const bobSignPub = ed25519.getPublicKey(bobSignPriv)
  const bobSpkPriv = crypto.getRandomValues(new Uint8Array(32))
  const bobSpkPub = x25519.getPublicKey(bobSpkPriv)
  const bobSpkSig = ed25519.sign(bobSpkPub, bobSignPriv)

  let activeBobBundle = {
    user_id: 'bob-tofu',
    identity_public_key: bytesToBase64(bobPub),
    identity_signing_key: bytesToBase64(bobSignPub),
    signed_prekey_public: bytesToBase64(bobSpkPub),
    signed_prekey_sig: bytesToBase64(bobSpkSig),
  }

  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => activeBobBundle,
  })

  // First contact: establishes TOFU pin
  const env1 = await aliceCrypto.encryptForRecipient('bob-tofu', 'Message 1 under trusted pin')
  assert.ok(env1.ciphertext)

  // 2. Server or attacker substitutes Bob's identity with Mallory's keys
  const malloryPriv = crypto.getRandomValues(new Uint8Array(32))
  const malloryPub = x25519.getPublicKey(malloryPriv)
  const mallorySignPriv = crypto.getRandomValues(new Uint8Array(32))
  const mallorySignPub = ed25519.getPublicKey(mallorySignPriv)
  const mallorySpkPriv = crypto.getRandomValues(new Uint8Array(32))
  const mallorySpkPub = x25519.getPublicKey(mallorySpkPriv)
  const mallorySpkSig = ed25519.sign(mallorySpkPub, mallorySignPriv)

  activeBobBundle = {
    user_id: 'bob-tofu',
    identity_public_key: bytesToBase64(malloryPub),
    identity_signing_key: bytesToBase64(mallorySignPub),
    signed_prekey_public: bytesToBase64(mallorySpkPub),
    signed_prekey_sig: bytesToBase64(mallorySpkSig),
  }

  // Clear memory cache so client re-evaluates prekeys
  aliceCrypto['prekeyCache'].clear()

  // Subsequent contact with changed identity must be rejected via KeyPinningMismatchError
  await assert.rejects(
    () => aliceCrypto.encryptForRecipient('bob-tofu', 'Message 2 with substituted key'),
    (err) => err instanceof KeyPinningMismatchError && /Contact identity key changed/.test(err.message)
  )

  // 3. User explicitly verifies and accepts the new identity
  await tofuPinStore.acceptNewIdentity('bob-tofu', bytesToBase64(malloryPub), bytesToBase64(mallorySignPub))

  // Clear memory cache again
  aliceCrypto['prekeyCache'].clear()

  // Now encryption succeeds under newly accepted identity
  const env2 = await aliceCrypto.encryptForRecipient('bob-tofu', 'Message 3 after explicit confirmation')
  assert.ok(env2.ciphertext)
})

test('Safety number binds both X25519 identity keys and Ed25519 signing keys deterministically', async () => {
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const aliceCrypto = new CryptoService()

  const userA = {
    userId: 'user-alice',
    identityPublicKey: bytesToBase64(new Uint8Array(32).fill(1)),
    identitySigningKey: bytesToBase64(new Uint8Array(32).fill(2)),
  }
  const userB = {
    userId: 'user-bob',
    identityPublicKey: bytesToBase64(new Uint8Array(32).fill(3)),
    identitySigningKey: bytesToBase64(new Uint8Array(32).fill(4)),
  }

  // Commutativity: safetyNumber(A, B) === safetyNumber(B, A)
  const numAB = await aliceCrypto.getSafetyNumber(userA, userB)
  const numBA = await aliceCrypto.getSafetyNumber(userB, userA)
  assert.strictEqual(numAB, numBA, 'Safety number must be commutative')
  assert.match(numAB, /^\d{4} \d{4} \d{4}$/, 'Safety number must be 12 digits formatted as XXXX XXXX XXXX')

  // Changing X25519 key must change safety number
  const userAChangedX = { ...userA, identityPublicKey: bytesToBase64(new Uint8Array(32).fill(9)) }
  const numChangedX = await aliceCrypto.getSafetyNumber(userAChangedX, userB)
  assert.notStrictEqual(numAB, numChangedX, 'Changing X25519 key must alter safety number')

  // Changing Ed25519 signing key must change safety number
  const userAChangedSign = { ...userA, identitySigningKey: bytesToBase64(new Uint8Array(32).fill(9)) }
  const numChangedSign = await aliceCrypto.getSafetyNumber(userAChangedSign, userB)
  assert.notStrictEqual(numAB, numChangedSign, 'Changing Ed25519 signing key must alter safety number')
})

test('Sender authentication: forged sender signature causes decryption rejection', async () => {
  const serverDirectory = new Map()

  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const bobCrypto = new CryptoService({
    post: async (_, body) => { serverDirectory.set('bob', { ...body, user_id: 'bob' }); return {} },
    get: async () => serverDirectory.get('bob'),
  })
  const bobId = await bobCrypto.ensureIdentityKeys()
  await bobCrypto.publishPrekeyBundle()

  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => serverDirectory.get('bob'),
  })
  aliceCrypto.setCurrentUserId('alice')
  const aliceId = await aliceCrypto.ensureIdentityKeys()

  const env = await aliceCrypto.encryptForRecipient('bob', 'Authenticated message from Alice', {
    conversationId: 'conv-100',
  })

  // Switch to Bob for decryption
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  // 1. Valid signature with matching sender key succeeds
  const validDecrypted = await bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, env.ciphertext, {
    expectedConversationId: 'conv-100',
    expectedSenderId: 'alice',
    senderSigningKey: aliceId.ed25519.publicKey,
  })
  assert.strictEqual(validDecrypted, 'Authenticated message from Alice')

  // 2. Tampered signature fails closed
  const envObj = JSON.parse(new TextDecoder().decode(base64ToBytes(env.ciphertext)))
  const sigBytes = base64ToBytes(envObj.sig)
  sigBytes[5] ^= 0xff
  envObj.sig = bytesToBase64(sigBytes)
  const tamperedCiphertext = bytesToBase64(new TextEncoder().encode(JSON.stringify(envObj)))

  const failResult = await bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, tamperedCiphertext, {
    expectedConversationId: 'conv-100',
    expectedSenderId: 'alice',
    senderSigningKey: aliceId.ed25519.publicKey,
  })
  assert.strictEqual(failResult, '[Encrypted message]', 'Tampered sender signature must return fail-closed sentinel')
})

test('Cross-conversation message replay: envelope cid mismatch causes decryption rejection', async () => {
  const serverDirectory = new Map()

  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const bobCrypto = new CryptoService({
    post: async (_, body) => { serverDirectory.set('bob', { ...body, user_id: 'bob' }); return {} },
    get: async () => serverDirectory.get('bob'),
  })
  await bobCrypto.publishPrekeyBundle()

  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => serverDirectory.get('bob'),
  })
  aliceCrypto.setCurrentUserId('alice')

  // Alice encrypts for Bob in conversation 'conv-channel-A'
  const env = await aliceCrypto.encryptForRecipient('bob', 'Message bound to Channel A', {
    conversationId: 'conv-channel-A',
  })

  // Bob attempts to decrypt in 'conv-channel-B' (replay attempt)
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  const replayResult = await bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, env.ciphertext, {
    expectedConversationId: 'conv-channel-B',
  })
  assert.strictEqual(replayResult, '[Encrypted message]', 'Cross-conversation replay must be rejected fail-closed')
})

test('OTPK lifecycle: consumed OTPK private key is deleted immediately upon decryption', async () => {
  const serverDirectory = new Map()

  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const bobCrypto = new CryptoService({
    post: async (_, body) => { serverDirectory.set('bob', { ...body, user_id: 'bob' }); return {} },
    get: async () => serverDirectory.get('bob'),
  })
  bobCrypto.setCurrentUserId('bob')
  await bobCrypto.publishPrekeyBundle()

  const initialOtpkStore = await keyStorage.loadOtpkStore()
  const initialKeys = Object.keys(initialOtpkStore)
  assert.ok(initialKeys.length > 0, 'Bob must have OTPKs stored')
  const consumedOtpk = initialKeys[0]

  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const aliceCrypto = new CryptoService({
    post: async () => ({}),
    get: async () => {
      const b = serverDirectory.get('bob')
      return { ...b, one_time_prekey: consumedOtpk }
    },
  })
  aliceCrypto.setCurrentUserId('alice')
  const aliceId = await aliceCrypto.ensureIdentityKeys()
  await aliceCrypto.publishPrekeyBundle()

  const env = await aliceCrypto.encryptForRecipient('bob', 'Message using Bob OTPK', { conversationId: 'conv-otpk' })

  // Switch to Bob and decrypt
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const decrypted = await bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, env.ciphertext, {
    expectedConversationId: 'conv-otpk',
    expectedSenderId: 'alice',
    senderSigningKey: aliceId.ed25519.publicKey,
  })
  assert.strictEqual(decrypted, 'Message using Bob OTPK')

  // Verify consumed OTPK private key was deleted from Bob's store
  const updatedOtpkStore = await keyStorage.loadOtpkStore()
  assert.strictEqual(updatedOtpkStore[consumedOtpk], undefined, 'Consumed OTPK private key must be deleted upon decryption')
})

test('Passphrase-based key backup v2: export and restore round-trip preserves all keys (600,000 PBKDF2 rounds)', async () => {
  const originStorage = createMockStorage()
  globalThis.window = { localStorage: originStorage }
  globalThis.localStorage = originStorage
  const originCrypto = new CryptoService()
  const originalIdentity = await originCrypto.ensureIdentityKeys()

  // 1. Export backup with strong passphrase (derives VEZA-BACKUP-v2 with 600,000 rounds)
  const passphrase = 'UltraSecurePassphrase2026!'
  const backupString = await originCrypto.exportBackup(passphrase)
  assert.ok(backupString.startsWith('VEZA-BACKUP-v2:'), 'Backup string must use v2 format with 600,000 rounds')

  // 2. Fresh new device storage (simulating Device B)
  const freshStorage = createMockStorage()
  globalThis.window = { localStorage: freshStorage }
  globalThis.localStorage = freshStorage
  const freshCrypto = new CryptoService()

  // Verify fresh device initially has no keys
  assert.strictEqual(await freshCrypto.hasLocalKeys(), false)

  // 3. Restore backup with wrong passphrase must fail
  await assert.rejects(
    () => freshCrypto.restoreBackup(backupString, 'WrongPassphrase!'),
    /Failed to decrypt backup/
  )

  // 4. Restore backup with tampered ciphertext must fail
  const parts = backupString.split(':')
  parts[3] = 'AAAA' + parts[3].slice(4)
  const tamperedBackup = parts.join(':')
  await assert.rejects(
    () => freshCrypto.restoreBackup(tamperedBackup, passphrase),
    /Failed to decrypt backup/
  )

  // 5. Restore backup with correct passphrase
  const restoredIdentity = await freshCrypto.restoreBackup(backupString, passphrase)
  assert.strictEqual(restoredIdentity.x25519.publicKey, originalIdentity.x25519.publicKey)
  assert.strictEqual(restoredIdentity.x25519.privateKey, originalIdentity.x25519.privateKey)
  assert.strictEqual(restoredIdentity.ed25519.publicKey, originalIdentity.ed25519.publicKey)
  assert.strictEqual(restoredIdentity.ed25519.privateKey, originalIdentity.ed25519.privateKey)
  assert.strictEqual(restoredIdentity.signedPrekey.publicKey, originalIdentity.signedPrekey.publicKey)

  // 6. Verify fresh device now has verified local keys
  assert.strictEqual(await freshCrypto.hasLocalKeys(), true)
})

test('Passphrase-based key backup v1 backward compatibility: restores legacy 100,000-round backups', async () => {
  // Synthesize a valid VEZA-BACKUP-v1 payload using 100,000 iterations
  const passphrase = 'LegacyPassphrase2025!'

  const xPriv = crypto.getRandomValues(new Uint8Array(32))
  const xPub = x25519.getPublicKey(xPriv)
  const edPriv = crypto.getRandomValues(new Uint8Array(32))
  const edPub = ed25519.getPublicKey(edPriv)
  const spkPriv = crypto.getRandomValues(new Uint8Array(32))
  const spkPub = x25519.getPublicKey(spkPriv)
  const spkSig = ed25519.sign(spkPub, edPriv)

  const legacyIdentity = {
    x25519: { publicKey: bytesToBase64(xPub), privateKey: bytesToBase64(xPriv) },
    ed25519: { publicKey: bytesToBase64(edPub), privateKey: bytesToBase64(edPriv) },
    signedPrekey: {
      publicKey: bytesToBase64(spkPub),
      privateKey: bytesToBase64(spkPriv),
      signature: bytesToBase64(spkSig),
    },
  }

  const salt = crypto.getRandomValues(new Uint8Array(16))
  const nonce = crypto.getRandomValues(new Uint8Array(24))
  const pwKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), { name: 'PBKDF2' }, false, ['deriveBits'])
  const derivedBits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    pwKey,
    256
  )
  const key = new Uint8Array(derivedBits)
  const ciphertext = xchacha20poly1305(key, nonce).encrypt(new TextEncoder().encode(JSON.stringify({ version: 1, identity: legacyIdentity })))
  const legacyBackupString = `VEZA-BACKUP-v1:${bytesToBase64(salt)}:${bytesToBase64(nonce)}:${bytesToBase64(ciphertext)}`

  const freshStorage = createMockStorage()
  globalThis.window = { localStorage: freshStorage }
  globalThis.localStorage = freshStorage
  const freshCrypto = new CryptoService()

  const restored = await freshCrypto.restoreBackup(legacyBackupString, passphrase)
  assert.strictEqual(restored.x25519.publicKey, legacyIdentity.x25519.publicKey)
  assert.strictEqual(restored.ed25519.publicKey, legacyIdentity.ed25519.publicKey)
})

// ─── 7. P0 Security Invariant Integration Tests ───────────────────────────────

test('P0 Integration: Missing sender signing key is rejected fail-closed', async () => {
  // Alice encrypts for Bob
  const serverDirectory = new Map()
  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  // Bob's API client cannot find Alice's bundle (returns not found)
  const bobCrypto = new CryptoService({
    post: async (_, body) => { serverDirectory.set('bob', { ...body, user_id: 'bob' }); return {} },
    get: async (path) => {
      const uid = path.replace('/crypto/prekeys/', '')
      if (uid === 'alice') throw new Error('Not found')
      return serverDirectory.get(uid)
    },
  })
  bobCrypto.setCurrentUserId('bob')
  await bobCrypto.publishPrekeyBundle()

  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const aliceCrypto = new CryptoService({
    post: async (_, body) => { serverDirectory.set('alice', { ...body, user_id: 'alice' }); return {} },
    get: async () => serverDirectory.get('bob'),
  })
  aliceCrypto.setCurrentUserId('alice')
  await aliceCrypto.publishPrekeyBundle()

  const env = await aliceCrypto.encryptForRecipient('bob', 'Unauthenticated message', {
    conversationId: 'conv-missing-sig-key',
  })

  // Bob attempts to decrypt without knowing or being able to resolve Alice's signing key
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  // 1. Without throwOnError (default): returns fail-closed sentinel '[Encrypted message]'
  const failClosedSentinel = await bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, env.ciphertext, {
    expectedConversationId: 'conv-missing-sig-key',
    expectedSenderId: 'alice',
  })
  assert.strictEqual(failClosedSentinel, '[Encrypted message]')

  // 2. With throwOnError: true: throws explicit security error
  await assert.rejects(
    () => bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, env.ciphertext, {
      expectedConversationId: 'conv-missing-sig-key',
      expectedSenderId: 'alice',
      throwOnError: true,
    }),
    /Sender identity verification failed: sender signing key is required for v3 envelope/
  )
})

test('P0 Integration: Forged sender signature is rejected fail-closed', async () => {
  const { aliceStorage, aliceCrypto, bobStorage, bobCrypto, aliceId } = await buildAliceBobSession()

  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const env = await aliceCrypto.encryptForRecipient('bob', 'Message before forgery', {
    conversationId: 'conv-forgery-test',
  })

  // Attacker tampers with the sender's Ed25519 signature in the envelope
  const envObj = JSON.parse(new TextDecoder().decode(base64ToBytes(env.ciphertext)))
  const sigBytes = base64ToBytes(envObj.sig)
  sigBytes[0] ^= 0x5a
  envObj.sig = bytesToBase64(sigBytes)
  const tamperedCiphertext = bytesToBase64(new TextEncoder().encode(JSON.stringify(envObj)))

  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  // 1. Default fail-closed sentinel
  const sentinel = await bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, tamperedCiphertext, {
    expectedConversationId: 'conv-forgery-test',
    expectedSenderId: 'alice',
    senderSigningKey: aliceId.ed25519.publicKey,
  })
  assert.strictEqual(sentinel, '[Encrypted message]')

  // 2. Explicit throw check
  await assert.rejects(
    () => bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, tamperedCiphertext, {
      expectedConversationId: 'conv-forgery-test',
      expectedSenderId: 'alice',
      senderSigningKey: aliceId.ed25519.publicKey,
      throwOnError: true,
    }),
    /Sender identity verification failed: invalid digital signature on message/
  )
})

test('P0 Integration: Wrong sender ID causes fail-closed rejection', async () => {
  const { aliceStorage, aliceCrypto, bobStorage, bobCrypto, aliceId } = await buildAliceBobSession()

  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const env = await aliceCrypto.encryptForRecipient('bob', 'Alice says hi', {
    conversationId: 'conv-sender-check',
  })

  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  // Bob expects sender to be 'mallory', but envelope is from 'alice'
  await assert.rejects(
    () => bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, env.ciphertext, {
      expectedConversationId: 'conv-sender-check',
      expectedSenderId: 'mallory',
      senderSigningKey: aliceId.ed25519.publicKey,
      throwOnError: true,
    }),
    /Sender identity mismatch: envelope sid alice != expected mallory/
  )
})

test('P0 Integration: Wrong conversation ID causes fail-closed rejection', async () => {
  const { aliceStorage, aliceCrypto, bobStorage, bobCrypto, aliceId } = await buildAliceBobSession()

  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const env = await aliceCrypto.encryptForRecipient('bob', 'Confidential chat A', {
    conversationId: 'conv-room-A',
  })

  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  // Bob decrypts inside 'conv-room-B' -> must fail
  await assert.rejects(
    () => bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, env.ciphertext, {
      expectedConversationId: 'conv-room-B',
      expectedSenderId: 'alice',
      senderSigningKey: aliceId.ed25519.publicKey,
      throwOnError: true,
    }),
    /Cross-conversation ciphertext replay detected: envelope cid conv-room-A != expected conv-room-B/
  )
})

test('P0 Integration: Missing conversation ID in envelope causes fail-closed rejection', async () => {
  const { aliceStorage, aliceCrypto, bobStorage, bobCrypto, aliceId } = await buildAliceBobSession()

  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  // Encrypt without conversation ID
  const env = await aliceCrypto.encryptForRecipient('bob', 'Missing CID message')

  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  // Bob requires expected conversation ID
  await assert.rejects(
    () => bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, env.ciphertext, {
      expectedConversationId: 'conv-strictly-required',
      expectedSenderId: 'alice',
      senderSigningKey: aliceId.ed25519.publicKey,
      throwOnError: true,
    }),
    /Cross-conversation ciphertext replay detected: envelope missing conversation ID/
  )
})

test('P0 Integration: Tampered ciphertext bytes rejected fail-closed', async () => {
  const { aliceStorage, aliceCrypto, bobStorage, bobCrypto, aliceId } = await buildAliceBobSession()

  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const env = await aliceCrypto.encryptForRecipient('bob', 'Payload to tamper', {
    conversationId: 'conv-tamper',
  })

  // Attacker tampers with the ciphertext inside envelope
  const envObj = JSON.parse(new TextDecoder().decode(base64ToBytes(env.ciphertext)))
  const contentBytes = base64ToBytes(envObj.c)
  contentBytes[2] ^= 0x42
  envObj.c = bytesToBase64(contentBytes)
  const tampered = bytesToBase64(new TextEncoder().encode(JSON.stringify(envObj)))

  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  // Signature verification fails over tampered ciphertext
  await assert.rejects(
    () => bobCrypto.decryptMessage(env.ephemeral_key, env.nonce, tampered, {
      expectedConversationId: 'conv-tamper',
      expectedSenderId: 'alice',
      senderSigningKey: aliceId.ed25519.publicKey,
      throwOnError: true,
    }),
    /Sender identity verification failed: invalid digital signature on message/
  )
})

test('P0 Integration: Attachment encryption/decryption round-trip with envelope authentication', async () => {
  const { aliceStorage, aliceCrypto, bobStorage, bobCrypto, aliceId } = await buildAliceBobSession()

  // 1. Alice creates and encrypts a file
  const fileData = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x11, 0x22, 0x33])
  const fakeFile = {
    name: 'secret-document.png',
    size: fileData.length,
    type: 'image/png',
    arrayBuffer: async () => fileData.buffer,
  }

  const encryptedAtt = await aliceCrypto.encryptAttachment(fakeFile)
  assert.ok(encryptedAtt.encryptedBlob)
  assert.ok(encryptedAtt.keyBase64)
  assert.ok(encryptedAtt.nonceBase64)

  // 2. Alice structures attachment envelope and encrypts inside v3 message
  const attEnvelope = {
    type: 'attachment',
    version: 1,
    file_id: 'file-uuid-777',
    file_name: fakeFile.name,
    file_size: fakeFile.size,
    mime_type: fakeFile.type,
    key: encryptedAtt.keyBase64,
    nonce: encryptedAtt.nonceBase64,
  }

  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage
  const envMsg = await aliceCrypto.encryptForRecipient('bob', JSON.stringify(attEnvelope), {
    conversationId: 'conv-attachment-room',
  })

  // 3. Bob receives and authenticates the outer v3 message
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage
  const decryptedText = await bobCrypto.decryptMessage(envMsg.ephemeral_key, envMsg.nonce, envMsg.ciphertext, {
    expectedConversationId: 'conv-attachment-room',
    expectedSenderId: 'alice',
    senderSigningKey: aliceId.ed25519.publicKey,
  })

  const receivedAtt = JSON.parse(decryptedText)
  assert.strictEqual(receivedAtt.type, 'attachment')
  assert.strictEqual(receivedAtt.file_id, 'file-uuid-777')
  assert.strictEqual(receivedAtt.key, encryptedAtt.keyBase64)

  // 4. Bob decrypts the downloaded attachment payload
  const encryptedAttBuffer = await encryptedAtt.encryptedBlob.arrayBuffer()
  const decryptedBlob = await bobCrypto.decryptAttachment(
    encryptedAttBuffer,
    receivedAtt.key,
    receivedAtt.nonce,
    receivedAtt.mime_type
  )
  const decryptedBytes = new Uint8Array(await decryptedBlob.arrayBuffer())

  // Byte-for-byte exact match with original file data
  assert.deepStrictEqual(decryptedBytes, fileData, 'Decrypted attachment must match original file bytes exactly')
})

test('P1 Integration: TOFU persistence failure fails closed when storage unavailable', async () => {
  // Simulate complete failure of both IndexedDB and localStorage
  const failingStorage = {
    setItem: () => { throw new Error('LocalStorage quota exceeded') },
    getItem: () => null,
    removeItem: () => {},
  }
  globalThis.window = {
    indexedDB: {
      open: () => {
        const req = { onerror: null }
        setTimeout(() => req.onerror?.(new Error('IndexedDB quota error')), 1)
        return req
      },
    },
    localStorage: failingStorage,
  }
  globalThis.localStorage = failingStorage

  const testPin = {
    userId: 'user-fail-tofu',
    identityPublicKey: bytesToBase64(new Uint8Array(32).fill(1)),
    identitySigningKey: bytesToBase64(new Uint8Array(32).fill(2)),
    pinnedAt: Date.now(),
    lastVerifiedAt: Date.now(),
    status: 'trusted',
    history: [],
  }

  await assert.rejects(
    () => tofuPinStore.savePin(testPin),
    /TOFU persistence failure: unable to durably store contact identity pin/
  )
})
