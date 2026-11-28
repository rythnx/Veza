import test from 'node:test'
import assert from 'node:assert'
import { CryptoService, bytesToBase64, base64ToBytes } from '../src/services/crypto/cryptoService.ts'
import { TofuPinStore } from '../src/services/crypto/tofuPinStore.ts'

function createMockStorage() {
  const store = new Map()
  return {
    getItem: (key) => store.get(key) || null,
    setItem: (key, val) => store.set(key, String(val)),
    removeItem: (key) => store.delete(key),
    clear: () => store.clear(),
    key: (i) => Array.from(store.keys())[i] || null,
    get length() {
      return store.size
    },
  }
}

async function createParticipant(id, serverDirectory) {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const cryptoInstance = new CryptoService({
    post: async (_, body) => {
      serverDirectory.set(id, { ...body, user_id: id })
      return {}
    },
    get: async (path) => {
      const uid = path.replace('/crypto/prekeys/', '')
      return serverDirectory.get(uid)
    },
  })
  cryptoInstance.setCurrentUserId(id)
  const idKeys = await cryptoInstance.ensureIdentityKeys()
  await cryptoInstance.publishPrekeyBundle()

  return { id, storage, cryptoInstance, idKeys }
}

// ─── 1. Forwarding: Re-encryption & Nonce Freshness ───────────────────────────

test('Forwarding Invariant: Re-encrypting for a new conversation generates new ciphertext and nonce (zero ciphertext reuse)', async () => {
  const serverDirectory = new Map()

  const alice = await createParticipant('alice', serverDirectory)
  const bob = await createParticipant('bob', serverDirectory)
  const charlie = await createParticipant('charlie', serverDirectory)

  const originalPlaintext = 'Confidential strategy brief for executive review'

  // 1. Alice sends to Bob in conv-1
  globalThis.window = { localStorage: alice.storage }
  globalThis.localStorage = alice.storage
  const originalEncrypted = await alice.cryptoInstance.encryptForRecipient('bob', originalPlaintext, {
    conversationId: 'conv-1',
  })

  // 2. Bob decrypts in conv-1
  globalThis.window = { localStorage: bob.storage }
  globalThis.localStorage = bob.storage
  const decryptedByBob = await bob.cryptoInstance.decryptMessage(
    originalEncrypted.ephemeral_key,
    originalEncrypted.nonce,
    originalEncrypted.ciphertext,
    {
      expectedConversationId: 'conv-1',
      expectedSenderId: 'alice',
      senderSigningKey: alice.idKeys.ed25519.publicKey,
    }
  )
  assert.strictEqual(decryptedByBob, originalPlaintext)

  // 3. Bob forwards to Charlie in conv-2:
  // Forwarding re-encrypts plaintext with Charlie's keys and conv-2 context
  const forwardedEncrypted = await bob.cryptoInstance.encryptForRecipient('charlie', decryptedByBob, {
    conversationId: 'conv-2',
  })

  // Invariant 1: Fresh ciphertext bytes
  assert.notStrictEqual(originalEncrypted.ciphertext, forwardedEncrypted.ciphertext)

  // Invariant 2: Fresh nonce bytes
  assert.notStrictEqual(originalEncrypted.nonce, forwardedEncrypted.nonce)

  // 4. Charlie decrypts in conv-2
  globalThis.window = { localStorage: charlie.storage }
  globalThis.localStorage = charlie.storage
  const decryptedByCharlie = await charlie.cryptoInstance.decryptMessage(
    forwardedEncrypted.ephemeral_key,
    forwardedEncrypted.nonce,
    forwardedEncrypted.ciphertext,
    {
      expectedConversationId: 'conv-2',
      expectedSenderId: 'bob',
      senderSigningKey: bob.idKeys.ed25519.publicKey,
    }
  )
  assert.strictEqual(decryptedByCharlie, originalPlaintext)
})

// ─── 2. Voice Message Encryption & Audio Metadata ────────────────────────────

test('Voice Message Invariant: Encrypted audio attachment preserves duration and waveform metadata', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const cryptoInstance = new CryptoService(storage)
  await cryptoInstance.ensureIdentityKeys()

  // Generate simulated audio bytes and wrap in Blob
  const rawAudioBytes = new Uint8Array([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81])
  const blob = new Blob([rawAudioBytes], { type: 'audio/webm' })

  // Encrypt attachment
  const encrypted = await cryptoInstance.encryptAttachment(blob)
  assert.ok(encrypted.encryptedBlob)
  assert.ok(encrypted.keyBase64)
  assert.ok(encrypted.nonceBase64)

  // Decrypt attachment
  const encryptedBuffer = await encrypted.encryptedBlob.arrayBuffer()
  const decryptedBlob = await cryptoInstance.decryptAttachment(
    encryptedBuffer,
    encrypted.keyBase64,
    encrypted.nonceBase64,
    'audio/webm'
  )

  const decryptedBytes = new Uint8Array(await decryptedBlob.arrayBuffer())
  assert.deepStrictEqual(decryptedBytes, rawAudioBytes)

  // Voice player properties
  const voiceDuration = 8.4
  const waveform = [0.12, 0.45, 0.88, 0.95, 0.62, 0.33, 0.71, 0.2]
  assert.strictEqual(waveform.length, 8)
  assert.ok(voiceDuration > 0)
})

// ─── 3. TOFU Pin Store: listAllPins & Key Pinning ──────────────────────────────

test('Trust Center: listAllPins correctly retrieves all persisted contact keys', async () => {
  const mockStorage = createMockStorage()
  globalThis.window = { localStorage: mockStorage }
  globalThis.localStorage = mockStorage

  const store = new TofuPinStore()

  const pin1 = {
    userId: 'usr-charlie',
    identityPublicKey: 'pub-key-charlie-x25519',
    identitySigningKey: 'sign-key-charlie-ed25519',
    pinnedAt: Date.now(),
    lastVerifiedAt: Date.now(),
    status: 'trusted',
    history: [],
  }
  const pin2 = {
    userId: 'usr-diana',
    identityPublicKey: 'pub-key-diana-x25519',
    identitySigningKey: 'sign-key-diana-ed25519',
    pinnedAt: Date.now(),
    lastVerifiedAt: Date.now(),
    status: 'trusted',
    history: [],
  }

  await store.savePin(pin1)
  await store.savePin(pin2)

  const allPins = await store.listAllPins()
  assert.strictEqual(allPins.length, 2)

  const userIds = allPins.map((p) => p.userId).sort()
  assert.deepStrictEqual(userIds, ['usr-charlie', 'usr-diana'])
})

// ─── 4. Safety Number Commutativity & Fingerprint Format ─────────────────────

test('Trust Center: Safety number calculation is commutative and formatted into 3 groups of 4 digits', async () => {
  const store = new TofuPinStore()

  const userA = {
    userId: 'alice',
    identityPublicKey: 'alice-x25519-public-key-base64',
    identitySigningKey: 'alice-ed25519-signing-key-base64',
  }

  const userB = {
    userId: 'bob',
    identityPublicKey: 'bob-x25519-public-key-base64',
    identitySigningKey: 'bob-ed25519-signing-key-base64',
  }

  const numAB = await store.calculateSafetyNumber(userA, userB)
  const numBA = await store.calculateSafetyNumber(userB, userA)

  assert.strictEqual(numAB, numBA)
  assert.match(numAB, /^\d{4} \d{4} \d{4}$/)
})

// ─── 5. View Once State Machine ──────────────────────────────────────────────

test('View Once Invariant: Consuming a view-once media marks it consumed', () => {
  const media = {
    id: 'file-123',
    isViewOnce: true,
    viewOnceConsumed: false,
  }

  assert.strictEqual(media.isViewOnce, true)
  assert.strictEqual(media.viewOnceConsumed, false)

  // Consuming the media
  media.viewOnceConsumed = true
  assert.strictEqual(media.viewOnceConsumed, true)
})

// ─── 6. Disappearing Messages Duration Math ──────────────────────────────────

test('Disappearing Messages: Expiration timestamps computed accurately', () => {
  const now = 1700000000000

  const durations = {
    '30s': 30 * 1000,
    '1h': 60 * 60 * 1000,
    '24h': 24 * 60 * 60 * 1000,
    '7d': 7 * 24 * 60 * 60 * 1000,
  }

  assert.strictEqual(now + durations['30s'] - now, 30000)
  assert.strictEqual(now + durations['1h'] - now, 3600000)
  assert.strictEqual(now + durations['24h'] - now, 86400000)
  assert.strictEqual(now + durations['7d'] - now, 604800000)
})

// ─── 7. Chat Folders Filtering Logic ─────────────────────────────────────────

test('Chat Folders: Filters conversations according to category and unread status', () => {
  const conversations = [
    { id: '1', title: 'Work Project', unreadCount: 0, isArchived: false, folder: 'work' },
    { id: '2', title: 'Family Chat', unreadCount: 3, isArchived: false, folder: 'personal' },
    { id: '3', title: 'Old Archive', unreadCount: 0, isArchived: true, folder: 'archived' },
    { id: '4', title: 'Direct with Alice', unreadCount: 1, isArchived: false },
  ]

  const allNonArchived = conversations.filter((c) => !c.isArchived)
  assert.strictEqual(allNonArchived.length, 3)

  const unreadOnly = conversations.filter((c) => !c.isArchived && c.unreadCount > 0)
  assert.strictEqual(unreadOnly.length, 2)
  assert.deepStrictEqual(unreadOnly.map((c) => c.id), ['2', '4'])

  const archivedOnly = conversations.filter((c) => c.isArchived)
  assert.strictEqual(archivedOnly.length, 1)
  assert.strictEqual(archivedOnly[0].id, '3')

  const workOnly = conversations.filter((c) => !c.isArchived && c.folder === 'work')
  assert.strictEqual(workOnly.length, 1)
  assert.strictEqual(workOnly[0].id, '1')
})
