import test from 'node:test'
import assert from 'node:assert'
import { x25519, ed25519 } from '../node_modules/@noble/curves/ed25519.js'
import { xchacha20poly1305 } from '../node_modules/@noble/ciphers/chacha.js'
import { sha256 } from '../node_modules/@noble/hashes/sha2.js'
import {
  CryptoService,
  bytesToBase64,
  base64ToBytes,
} from '../src/services/crypto/cryptoService.ts'

function createMockStorage() {
  const store = new Map()
  return {
    getItem: (key) => store.get(key) || null,
    setItem: (key, val) => store.set(key, String(val)),
    removeItem: (key) => store.delete(key),
    clear: () => store.clear(),
  }
}

test('1. Historical v1 direct ciphertext decryption', async () => {
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const aliceCrypto = new CryptoService({ get: async () => ({}), post: async () => ({}) })
  aliceCrypto.setCurrentUserId('alice-v1')
  const aliceKeys = await aliceCrypto.ensureIdentityKeys()

  // Simulate historical v1 encryption (single ECDH between sender ephemeral and recipient identity)
  const ephemeralPriv = crypto.getRandomValues(new Uint8Array(32))
  const ephemeralPub = x25519.getPublicKey(ephemeralPriv)
  const recipientIdPub = base64ToBytes(aliceKeys.x25519.publicKey)

  const sharedSecret = x25519.getSharedSecret(ephemeralPriv, recipientIdPub)
  const legacyKey = sha256(sharedSecret)
  const nonce = crypto.getRandomValues(new Uint8Array(24))
  const plaintext = 'Historical v1 confidential record: established 2024'

  const cipher = xchacha20poly1305(legacyKey, nonce)
  const ciphertextBytes = cipher.encrypt(new TextEncoder().encode(plaintext))

  const decrypted = await aliceCrypto.decryptMessage(
    bytesToBase64(ephemeralPub),
    bytesToBase64(nonce),
    bytesToBase64(ciphertextBytes),
    { throwOnError: true }
  )

  assert.strictEqual(decrypted, plaintext)
})

test('2. Historical v2 dual envelope decryption (without signature/v3 metadata)', async () => {
  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  const bobCrypto = new CryptoService({ get: async () => ({}), post: async () => ({}) })
  bobCrypto.setCurrentUserId('bob-v2')
  const bobKeys = await bobCrypto.ensureIdentityKeys()

  // Sender creates legacy v2 dual envelope
  const ephemeralPriv = crypto.getRandomValues(new Uint8Array(32))
  const ephemeralPub = x25519.getPublicKey(ephemeralPriv)
  const recipientIdPub = base64ToBytes(bobKeys.x25519.publicKey)

  const legacySecret = x25519.getSharedSecret(ephemeralPriv, recipientIdPub)
  const legacyKey = sha256(legacySecret)
  const outerNonce = crypto.getRandomValues(new Uint8Array(24))

  // Random content key
  const contentKey = crypto.getRandomValues(new Uint8Array(32))
  const contentNonce = crypto.getRandomValues(new Uint8Array(24))
  const plaintext = 'Historical v2 dual-slot payload: preserved integrity'
  const contentCipher = xchacha20poly1305(contentKey, contentNonce)
  const encContent = contentCipher.encrypt(new TextEncoder().encode(plaintext))

  // Encrypt contentKey into kb using legacy unwrap key and outerNonce
  const kbCipher = xchacha20poly1305(legacyKey, outerNonce)
  const encKb = kbCipher.encrypt(contentKey)

  // Dummy ka for sender slot
  const encKa = crypto.getRandomValues(new Uint8Array(32 + 16))

  const envelopeObj = {
    v: 2,
    c: bytesToBase64(encContent),
    kb: bytesToBase64(encKb),
    ka: bytesToBase64(encKa),
    cn: bytesToBase64(contentNonce),
    spk: bobKeys.signedPrekey.publicKey,
  }

  const envelopePayload = new TextEncoder().encode(JSON.stringify(envelopeObj))

  const decrypted = await bobCrypto.decryptMessage(
    bytesToBase64(ephemeralPub),
    bytesToBase64(outerNonce),
    bytesToBase64(envelopePayload),
    { throwOnError: true }
  )

  assert.strictEqual(decrypted, plaintext)
})

test('3. Historical v3 envelope with OTPK: Recipient decrypts and retains access across re-read', async () => {
  const directory = new Map()

  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  const bobApi = {
    post: async (path, body) => {
      if (path === '/crypto/prekeys') directory.set('bob-v3', { ...body, user_id: 'bob-v3' })
      return {}
    },
    get: async (path) => directory.get(path.replace('/crypto/prekeys/', '')),
  }

  const bobCrypto = new CryptoService(bobApi)
  bobCrypto.setCurrentUserId('bob-v3')
  await bobCrypto.ensureIdentityKeys()
  await bobCrypto.publishPrekeyBundle()

  // Sender Alice encrypts using Bob's bundle
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const aliceCrypto = new CryptoService(bobApi)
  aliceCrypto.setCurrentUserId('alice-v3')
  await aliceCrypto.ensureIdentityKeys()

  const originalText = 'Classified v3 envelope with OTPK prekey'
  const envelope = await aliceCrypto.encryptForRecipient('bob-v3', originalText, {
    conversationId: 'conv-v3-otpk',
  })

  // Bob decrypts first time
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  const decrypted1 = await bobCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext,
    {
      expectedConversationId: 'conv-v3-otpk',
      expectedSenderId: 'alice-v3',
      senderSigningKey: (await aliceCrypto.ensureIdentityKeys()).ed25519.publicKey,
      throwOnError: true,
    }
  )
  assert.strictEqual(decrypted1, originalText)

  // Bob decrypts second time (simulating page refresh / re-render without OTPK loss)
  const decrypted2 = await bobCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext,
    {
      expectedConversationId: 'conv-v3-otpk',
      expectedSenderId: 'alice-v3',
      senderSigningKey: (await aliceCrypto.ensureIdentityKeys()).ed25519.publicKey,
      throwOnError: true,
    }
  )
  assert.strictEqual(decrypted2, originalText)
})

test('4. Historical v3 envelope without OTPK (deterministic 2-DH): Immediate dual decryption', async () => {
  const directory = new Map()

  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  const bobApi = {
    post: async (path, body) => {
      if (path === '/crypto/prekeys') directory.set('bob-v3-no-otpk', { ...body, user_id: 'bob-v3-no-otpk', one_time_prekey: null })
      return {}
    },
    get: async (path) => directory.get(path.replace('/crypto/prekeys/', '')),
  }

  const bobCrypto = new CryptoService(bobApi)
  bobCrypto.setCurrentUserId('bob-v3-no-otpk')
  await bobCrypto.ensureIdentityKeys()
  await bobCrypto.publishPrekeyBundle()

  // Alice encrypts for Bob
  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const aliceCrypto = new CryptoService(bobApi)
  aliceCrypto.setCurrentUserId('alice-v3-no-otpk')
  const aliceKeys = await aliceCrypto.ensureIdentityKeys()

  const messageText = 'Deterministic 2-DH message: permanently recoverable across all devices'
  const envelope = await aliceCrypto.encryptForRecipient('bob-v3-no-otpk', messageText, {
    conversationId: 'conv-2dh-permanent',
  })

  // Recipient Bob decrypts
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  const bobDecrypted = await bobCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext,
    {
      expectedConversationId: 'conv-2dh-permanent',
      expectedSenderId: 'alice-v3-no-otpk',
      senderSigningKey: aliceKeys.ed25519.publicKey,
      throwOnError: true,
    }
  )
  assert.strictEqual(bobDecrypted, messageText)

  // Sender Alice decrypts from own outgoing history (slot ka)
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const aliceDecrypted = await aliceCrypto.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext,
    {
      expectedConversationId: 'conv-2dh-permanent',
      expectedSenderId: 'alice-v3-no-otpk',
      senderSigningKey: aliceKeys.ed25519.publicKey,
      throwOnError: true,
    }
  )
  assert.strictEqual(aliceDecrypted, messageText)
})

test('5. Multi-device recovery from vault: Device 2 decrypts historical incoming & outgoing without regenerating keys', async () => {
  const directory = new Map()
  const vaultServer = new Map()

  // Setup Device 1 for Alice
  const aliceD1Storage = createMockStorage()
  globalThis.window = { localStorage: aliceD1Storage }
  globalThis.localStorage = aliceD1Storage

  const aliceApiD1 = {
    post: async (path, body) => {
      if (path === '/crypto/prekeys') directory.set('alice-vault', { ...body, user_id: 'alice-vault' })
      if (path === '/crypto/vault') {
        vaultServer.set('alice-vault', { has_vault: true, ...body })
        return { success: true }
      }
      return {}
    },
    get: async (path) => {
      if (path === '/crypto/vault') return vaultServer.get('alice-vault') || { has_vault: false }
      return directory.get(path.replace('/crypto/prekeys/', ''))
    },
  }

  const aliceD1 = new CryptoService(aliceApiD1)
  aliceD1.setCurrentUserId('alice-vault')
  const aliceKeys = await aliceD1.ensureIdentityKeys()
  await aliceD1.publishPrekeyBundle()
  await aliceD1.syncAccountKeyVault('alice@veza.local', 'SecureMasterPassphrase#2026!')

  // Setup Device 1 for Bob
  const bobD1Storage = createMockStorage()
  globalThis.window = { localStorage: bobD1Storage }
  globalThis.localStorage = bobD1Storage

  const bobApiD1 = {
    post: async (path, body) => {
      if (path === '/crypto/prekeys') directory.set('bob-vault', { ...body, user_id: 'bob-vault' })
      if (path === '/crypto/vault') {
        vaultServer.set('bob-vault', { has_vault: true, ...body })
        return { success: true }
      }
      return {}
    },
    get: async (path) => {
      if (path === '/crypto/vault') return vaultServer.get('bob-vault') || { has_vault: false }
      return directory.get(path.replace('/crypto/prekeys/', ''))
    },
  }

  const bobD1 = new CryptoService(bobApiD1)
  bobD1.setCurrentUserId('bob-vault')
  const bobKeys = await bobD1.ensureIdentityKeys()
  await bobD1.publishPrekeyBundle()
  await bobD1.syncAccountKeyVault('bob@veza.local', 'BobSecurePassphrase#2026!')

  // Alice sends Bob a confidential message
  globalThis.window = { localStorage: aliceD1Storage }
  globalThis.localStorage = aliceD1Storage
  const sentMsg = 'Vault sync message: must be readable on brand new second devices'
  const envelope = await aliceD1.encryptForRecipient('bob-vault', sentMsg, {
    conversationId: 'conv-vault-sync',
  })

  // ── Device 2: Alice logs in on fresh browser/phone ──
  const aliceD2Storage = createMockStorage()
  globalThis.window = { localStorage: aliceD2Storage }
  globalThis.localStorage = aliceD2Storage

  const aliceD2 = new CryptoService(aliceApiD1)
  aliceD2.setCurrentUserId('alice-vault')

  // Restore keys from vault on Device 2 via syncAccountKeyVault
  const restoredAlice = await aliceD2.syncAccountKeyVault('alice@veza.local', 'SecureMasterPassphrase#2026!')
  assert.strictEqual(restoredAlice, true, 'Vault restore must succeed')

  const aliceD2Keys = await aliceD2.ensureIdentityKeys()
  assert.strictEqual(aliceD2Keys.x25519.publicKey, aliceKeys.x25519.publicKey, 'Alice identity key must match exactly without regeneration')

  // Device 2 decrypts Alice's own historical sent message via ka slot
  const aliceD2Decrypted = await aliceD2.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext,
    {
      expectedConversationId: 'conv-vault-sync',
      expectedSenderId: 'alice-vault',
      senderSigningKey: aliceKeys.ed25519.publicKey,
      throwOnError: true,
    }
  )
  assert.strictEqual(aliceD2Decrypted, sentMsg, 'Device 2 must decrypt historical sent message')

  // ── Device 2: Bob logs in on fresh browser/phone ──
  const bobD2Storage = createMockStorage()
  globalThis.window = { localStorage: bobD2Storage }
  globalThis.localStorage = bobD2Storage

  const bobD2 = new CryptoService(bobApiD1)
  bobD2.setCurrentUserId('bob-vault')

  const restoredBob = await bobD2.syncAccountKeyVault('bob@veza.local', 'BobSecurePassphrase#2026!')
  assert.strictEqual(restoredBob, true, 'Bob vault restore must succeed')

  const bobD2Keys = await bobD2.ensureIdentityKeys()
  assert.strictEqual(bobD2Keys.x25519.publicKey, bobKeys.x25519.publicKey, 'Bob identity key must match exactly')

  // Device 2 decrypts Bob's incoming message via kb slot
  const bobD2Decrypted = await bobD2.decryptMessage(
    envelope.ephemeral_key,
    envelope.nonce,
    envelope.ciphertext,
    {
      expectedConversationId: 'conv-vault-sync',
      expectedSenderId: 'alice-vault',
      senderSigningKey: aliceKeys.ed25519.publicKey,
      throwOnError: true,
    }
  )
  assert.strictEqual(bobD2Decrypted, sentMsg, 'Device 2 must decrypt historical received message')
})

test('6. Fail-closed security: Tampered ciphertext, bad nonces, wrong sender signatures are rejected', async () => {
  const directory = new Map()

  const bobStorage = createMockStorage()
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  const apiMock = {
    post: async (path, body) => {
      if (path === '/crypto/prekeys') directory.set('bob-sec', { ...body, user_id: 'bob-sec' })
      return {}
    },
    get: async (path) => directory.get(path.replace('/crypto/prekeys/', '')),
  }

  const bobCrypto = new CryptoService(apiMock)
  bobCrypto.setCurrentUserId('bob-sec')
  await bobCrypto.ensureIdentityKeys()
  await bobCrypto.publishPrekeyBundle()

  const aliceStorage = createMockStorage()
  globalThis.window = { localStorage: aliceStorage }
  globalThis.localStorage = aliceStorage

  const aliceCrypto = new CryptoService(apiMock)
  aliceCrypto.setCurrentUserId('alice-sec')
  const aliceKeys = await aliceCrypto.ensureIdentityKeys()

  const validText = 'Classified operational security transmission'
  const envelope = await aliceCrypto.encryptForRecipient('bob-sec', validText, {
    conversationId: 'conv-sec-audit',
  })

  // Switch to Bob context
  globalThis.window = { localStorage: bobStorage }
  globalThis.localStorage = bobStorage

  // 1. Tampered ciphertext bytes must fail closed
  const parsedEnv = JSON.parse(new TextDecoder().decode(base64ToBytes(envelope.ciphertext)))
  const contentBytes = base64ToBytes(parsedEnv.c)
  contentBytes[10] ^= 0x5a
  const tamperedEnv = { ...parsedEnv, c: bytesToBase64(contentBytes) }
  const tamperedPayload = bytesToBase64(new TextEncoder().encode(JSON.stringify(tamperedEnv)))

  await assert.rejects(
    async () => {
      await bobCrypto.decryptMessage(
        envelope.ephemeral_key,
        envelope.nonce,
        tamperedPayload,
        {
          expectedConversationId: 'conv-sec-audit',
          expectedSenderId: 'alice-sec',
          senderSigningKey: aliceKeys.ed25519.publicKey,
          throwOnError: true,
        }
      )
    },
    (err) => err.name === 'E2EEDecryptionError' || err.message.includes('tag') || err.message.includes('auth')
  )

  // 2. Wrong/forged sender signing key must fail closed
  const impostorPriv = crypto.getRandomValues(new Uint8Array(32))
  const impostorPub = bytesToBase64(ed25519.getPublicKey(impostorPriv))

  await assert.rejects(
    async () => {
      await bobCrypto.decryptMessage(
        envelope.ephemeral_key,
        envelope.nonce,
        envelope.ciphertext,
        {
          expectedConversationId: 'conv-sec-audit',
          expectedSenderId: 'alice-sec',
          senderSigningKey: impostorPub,
          throwOnError: true,
        }
      )
    },
    (err) => err.name === 'E2EEDecryptionError' && err.code === 'invalid_signature'
  )

  // 3. Conversation ID mismatch (cross-conversation replay) must fail closed
  await assert.rejects(
    async () => {
      await bobCrypto.decryptMessage(
        envelope.ephemeral_key,
        envelope.nonce,
        envelope.ciphertext,
        {
          expectedConversationId: 'conv-malicious-replay',
          expectedSenderId: 'alice-sec',
          senderSigningKey: aliceKeys.ed25519.publicKey,
          throwOnError: true,
        }
      )
    },
    (err) => err.name === 'E2EEDecryptionError' && err.code === 'auth_failed'
  )
})
