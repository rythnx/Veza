/**
 * VEZA Adversarial Security Verification Tests
 *
 * Empirically probes security claims, assumptions, and edge cases:
 *   1. Same-Origin XSS Extraction of Device Wrap Key & Private Keys
 *   2. Session Token Plaintext Exfiltration from LocalStorage
 *   3. Unsafe Legacy Key Purge & Unintended Identity Regeneration Hazard
 *   4. OTPK Forward-Secrecy Evaluation: Verifying 2-DH vs 3-DH in v3 Envelopes
 *   5. Vault v2 Passphrase Decoupling / Zero-Knowledge Analysis
 */

import { test } from 'node:test'
import assert from 'node:assert'
import { CryptoService, E2EEDecryptionError } from '../src/services/crypto/cryptoService.ts'
import { keyStorage, bytesToBase64, base64ToBytes } from '../src/services/crypto/keyStorage.ts'
import { apiClient } from '../src/services/api/apiClient.ts'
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

test('Adversarial 1: Wrapping keys are eliminated from localStorage under Phase 2 architecture', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const cryptoSvc = new CryptoService()
  cryptoSvc.setCurrentUserId('victim-user')
  const originalIdentity = await cryptoSvc.ensureIdentityKeys()

  // Verify that wrap key is NOT persisted in localStorage
  const wrapKeyB64 = storage.getItem('veza_wrap_victim-user')
  assert.strictEqual(wrapKeyB64, null, 'Vulnerability resolved: Wrap key is NOT stored in localStorage')

  // Verify that an attacker inspecting localStorage cannot find any wrap keys
  for (let i = 0; i < storage.length; i++) {
    const key = storage.key(i)
    assert.ok(!key.startsWith('veza_wrap_'), `No wrap keys permitted in localStorage: found ${key}`)
    assert.ok(!key.endsWith('_priv'), `No plaintext private keys permitted in localStorage: found ${key}`)
  }

  // Identity is still fully valid in memory
  assert.ok(originalIdentity.x25519.publicKey)
})

test('Adversarial 2: Session token is eliminated from localStorage (HttpOnly cookie architecture active)', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const testSessionToken = 'session_secret_bearer_token_xyz987'
  apiClient.setToken(testSessionToken)

  // Verify token is NOT written to localStorage
  const exfiltratedToken = storage.getItem('veza_token')
  assert.strictEqual(exfiltratedToken, null, 'Session token must never be written to localStorage')
})

test('Adversarial 3: Safe purge order preserves legacy keys if storage write fails during migration', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const ns = 'migration-victim'

  // Generate authentic 32-byte keypairs
  const xPrivBytes = crypto.getRandomValues(new Uint8Array(32))
  const xPubBytes = x25519.getPublicKey(xPrivBytes)
  const edPrivBytes = crypto.getRandomValues(new Uint8Array(32))
  const edPubBytes = ed25519.getPublicKey(edPrivBytes)
  const spkPrivBytes = crypto.getRandomValues(new Uint8Array(32))
  const spkPubBytes = x25519.getPublicKey(spkPrivBytes)
  const spkSigBytes = ed25519.sign(spkPubBytes, edPrivBytes)

  const xPub = bytesToBase64(xPubBytes)
  const xPriv = bytesToBase64(xPrivBytes)
  const edPub = bytesToBase64(edPubBytes)
  const edPriv = bytesToBase64(edPrivBytes)
  const spkPub = bytesToBase64(spkPubBytes)
  const spkPriv = bytesToBase64(spkPrivBytes)
  const spkSig = bytesToBase64(spkSigBytes)

  // Populate legacy plaintext keys in localStorage
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_pub`, xPub)
  storage.setItem(`veza_e2ee_identity_${ns}_x25519_priv`, xPriv)
  storage.setItem(`veza_e2ee_identity_${ns}_ed25519_pub`, edPub)
  storage.setItem(`veza_e2ee_identity_${ns}_ed25519_priv`, edPriv)
  storage.setItem(`veza_e2ee_identity_${ns}_signed_prekey_${ns}_pub`, spkPub)
  storage.setItem(`veza_e2ee_identity_${ns}_signed_prekey_${ns}_priv`, spkPriv)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_pub`, spkPub)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_priv`, spkPriv)
  storage.setItem(`veza_e2ee_signed_prekey_${ns}_sig`, spkSig)

  // Simulate saveIdentity being called, but localStorage.setItem for enc record fails (e.g. quota exceeded)
  const originalSetItem = storage.setItem
  storage.setItem = (k, v) => {
    if (k.includes('_enc_')) {
      throw new Error('QuotaExceededError: storage is full')
    }
    return originalSetItem(k, v)
  }

  // Attempt saveIdentity
  const identityToSave = {
    x25519: { publicKey: xPub, privateKey: xPriv },
    ed25519: { publicKey: edPub, privateKey: edPriv },
    signedPrekey: { publicKey: spkPub, privateKey: spkPriv, signature: spkSig },
  }

  await assert.rejects(
    async () => {
      await keyStorage.saveIdentity(identityToSave, ns)
    },
    /Device key persistence failure/
  )

  // Verify that plaintext private keys ARE PRESERVED because encrypted write failed!
  assert.strictEqual(storage.getItem(`veza_e2ee_identity_${ns}_x25519_priv`), xPriv, 'Legacy x25519 private key was safely preserved')
  assert.strictEqual(storage.getItem(`veza_e2ee_identity_${ns}_ed25519_priv`), edPriv, 'Legacy ed25519 private key was safely preserved')
  assert.strictEqual(storage.getItem(`veza_e2ee_identity_enc_${ns}`), null, 'Encrypted record failed to write')

  // Restore storage
  storage.setItem = originalSetItem

  // Now when loadIdentity runs, it can still recover the legacy identity rather than losing it!
  const recoveredIdentity = await keyStorage.loadIdentity(ns)
  assert.strictEqual(recoveredIdentity.x25519.privateKey, xPriv, 'Legacy identity recovered safely')
})

test('Adversarial 4: OTPK is not included in modern v3 sender envelope derivation (2-DH fallback)', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const aliceSvc = new CryptoService()
  aliceSvc.setCurrentUserId('alice-sender')
  await aliceSvc.ensureIdentityKeys()

  const bobSvc = new CryptoService()
  bobSvc.setCurrentUserId('bob-recipient')
  const bobIdentity = await bobSvc.ensureIdentityKeys()

  // Generate an authentic OTPK for Bob
  const bobOtpkPriv = crypto.getRandomValues(new Uint8Array(32))
  const bobOtpkPub = x25519.getPublicKey(bobOtpkPriv)
  const otpkPubB64 = bytesToBase64(bobOtpkPub)

  // Inject Bob's bundle into Alice's cache with an OTPK present
  const bundle = {
    identity_public_key: bobIdentity.x25519.publicKey,
    identity_signing_key: bobIdentity.ed25519.publicKey,
    signed_prekey_public: bobIdentity.signedPrekey.publicKey,
    signed_prekey_sig: bobIdentity.signedPrekey.signature,
    one_time_prekey: otpkPubB64,
  }

  // Pre-seed prekeyCache with valid expiration
  aliceSvc['prekeyCache'].set('bob-recipient', { bundle, expiresAt: Date.now() + 60000 })

  // Alice encrypts for Bob
  const encrypted = await aliceSvc.encryptForRecipient(
    'bob-recipient',
    'Secret message testing OTPK inclusion',
    { conversationId: 'conv-123' }
  )

  // Parse the ciphertext envelope
  const envelopeJsonStr = new TextDecoder().decode(base64ToBytes(encrypted.ciphertext))
  const envelope = JSON.parse(envelopeJsonStr)

  // Verify findings:
  // 1. Envelope version is 3
  assert.strictEqual(envelope.v, 3)
  // 2. Finding: envelope.otpk is NOT present!
  assert.strictEqual(envelope.otpk, undefined, 'Envelope v3 does not include otpk field')
  // 3. Bob can decrypt even WITHOUT saving the OTPK private key in Bob store, proving 2-DH was used!
  const decrypted = await bobSvc.decryptMessage(
    encrypted.ephemeral_key,
    encrypted.nonce,
    encrypted.ciphertext,
    {
      expectedConversationId: 'conv-123',
      expectedSenderId: 'alice-sender',
      senderSigningKey: (await aliceSvc.ensureIdentityKeys()).ed25519.publicKey,
    }
  )

  assert.strictEqual(decrypted, 'Secret message testing OTPK inclusion', 'Decryption succeeded with 2-DH without needing Bob OTPK private key')
})
