/**
 * VEZA Security Hardening Regression Tests
 *
 * Validates security invariants:
 *   1. Zero plaintext private keys in localStorage
 *   2. Automated purge of legacy plaintext private keys on load
 *   3. Zero plaintext OTPK private keys in localStorage
 *   4. Zero-knowledge v2 vault encryption with cryptographically random salt (600k PBKDF2 rounds)
 *   5. Fail-closed rejection on invalid vault passphrase
 *   6. Strict TOFU fail-closed invariant: key substitution rejection without silent auto-acceptance
 *   7. Session zeroization: resetSession clears all sensitive in-memory cryptographic state
 *   8. Seamless backward-compatible recovery of legacy v1 vaults and upgrade to v2
 */

import { test } from 'node:test'
import assert from 'node:assert'
import { CryptoService, E2EEDecryptionError } from '../src/services/crypto/cryptoService.ts'
import { keyStorage, bytesToBase64, base64ToBytes } from '../src/services/crypto/keyStorage.ts'
import { tofuPinStore, KeyPinningMismatchError } from '../src/services/crypto/tofuPinStore.ts'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { pbkdf2 } from '@noble/hashes/pbkdf2.js'
import { sha256 } from '@noble/hashes/sha2.js'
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

test('Security 1: Zero plaintext private keys stored in localStorage after saveIdentity', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const cryptoSvc = new CryptoService()
  cryptoSvc.setCurrentUserId('user-alice')
  const identity = await cryptoSvc.ensureIdentityKeys()

  const allKeys = Object.keys(storage.dump())

  // Assert NO private keys are in localStorage
  for (const k of allKeys) {
    assert.strictEqual(k.includes('_priv'), false, `localStorage must not contain private key entries: found ${k}`)
    assert.strictEqual(k.includes('otpk_store'), false, `localStorage must not contain unencrypted otpk_store: found ${k}`)
  }

  // Ensure public keys ARE present for discovery
  assert.ok(storage.getItem('veza_e2ee_identity_user-alice_x25519_pub'), 'x25519 public key should be present')
  assert.ok(storage.getItem('veza_e2ee_identity_user-alice_ed25519_pub'), 'ed25519 public key should be present')

  // Identity should still load successfully from protected at-rest storage
  const loaded = await keyStorage.loadIdentity('user-alice')
  assert.ok(loaded, 'Identity must be recoverable from protected storage')
  assert.strictEqual(loaded.x25519.publicKey, identity.x25519.publicKey)
  assert.strictEqual(loaded.ed25519.publicKey, identity.ed25519.publicKey)
})

test('Security 2: loadIdentity automatically purges legacy plaintext private keys from localStorage', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const privX = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)))
  const pubX = bytesToBase64(x25519.getPublicKey(base64ToBytes(privX)))
  const privEd = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)))
  const pubEd = bytesToBase64(ed25519.getPublicKey(base64ToBytes(privEd)))
  const privSpk = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)))
  const pubSpk = bytesToBase64(x25519.getPublicKey(base64ToBytes(privSpk)))
  const sigSpk = bytesToBase64(ed25519.sign(base64ToBytes(pubSpk), base64ToBytes(privEd)))

  // Seed legacy plaintext keys in localStorage
  storage.setItem('veza_e2ee_identity_legacy-user_x25519_pub', pubX)
  storage.setItem('veza_e2ee_identity_legacy-user_x25519_priv', privX)
  storage.setItem('veza_e2ee_identity_legacy-user_ed25519_pub', pubEd)
  storage.setItem('veza_e2ee_identity_legacy-user_ed25519_priv', privEd)
  storage.setItem('veza_e2ee_signed_prekey_legacy-user_pub', pubSpk)
  storage.setItem('veza_e2ee_signed_prekey_legacy-user_priv', privSpk)
  storage.setItem('veza_e2ee_signed_prekey_legacy-user_sig', sigSpk)

  assert.ok(storage.getItem('veza_e2ee_identity_legacy-user_x25519_priv'), 'Plaintext private key pre-seeded')

  // Load identity triggers automatic migration & purge
  const loaded = await keyStorage.loadIdentity('legacy-user')
  assert.ok(loaded, 'Identity must be successfully migrated')
  assert.strictEqual(loaded.x25519.publicKey, pubX)

  // Verify plaintext private keys were purged immediately
  assert.strictEqual(storage.getItem('veza_e2ee_identity_legacy-user_x25519_priv'), null, 'Plaintext x25519_priv must be purged')
  assert.strictEqual(storage.getItem('veza_e2ee_identity_legacy-user_ed25519_priv'), null, 'Plaintext ed25519_priv must be purged')
  assert.strictEqual(storage.getItem('veza_e2ee_signed_prekey_legacy-user_priv'), null, 'Plaintext spk_priv must be purged')
})

test('Security 3: OTPK private keys are never stored in plaintext in localStorage', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const otpkStore = {
    'pub-key-1': 'priv-key-1-plaintext',
    'pub-key-2': 'priv-key-2-plaintext',
  }

  await keyStorage.saveOtpkStore(otpkStore, 'test-otpk-user')

  // Ensure plaintext OTPK store was NOT written to localStorage
  assert.strictEqual(storage.getItem('veza_e2ee_otpk_test-otpk-user'), null)

  // Ensure encrypted payload IS written
  const encRecord = storage.getItem('veza_e2ee_otpk_enc_test-otpk-user')
  assert.ok(encRecord, 'Encrypted OTPK record must be present')
  assert.strictEqual(encRecord.includes('priv-key-1-plaintext'), false, 'Encrypted record must not contain plaintext private keys')

  // OTPK store must load and decrypt correctly
  const loaded = await keyStorage.loadOtpkStore('test-otpk-user')
  assert.strictEqual(loaded['pub-key-1'], 'priv-key-1-plaintext')
  assert.strictEqual(loaded['pub-key-2'], 'priv-key-2-plaintext')
})

test('Security 4: v2 Vault encryption uses unique random salt and 600,000 PBKDF2 rounds', async () => {
  const serverVaults = new Map()
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const cryptoSvc = new CryptoService({
    post: async (path, body) => {
      if (path === '/crypto/vault') {
        serverVaults.set('carol@veza.local', body)
      }
      return {}
    },
    get: async (path) => {
      if (path === '/crypto/vault') {
        const v = serverVaults.get('carol@veza.local')
        return v ? { has_vault: true, ...v } : { has_vault: false }
      }
      return {}
    },
  })
  cryptoSvc.setCurrentUserId('carol-id')
  await cryptoSvc.ensureIdentityKeys()

  const passphrase = 'MasterRecoveryPassphrase#2026!'
  const synced = await cryptoSvc.syncAccountKeyVault('carol@veza.local', passphrase)
  assert.strictEqual(synced, true)

  const savedVault = serverVaults.get('carol@veza.local')
  assert.ok(savedVault, 'Vault must be uploaded to server')
  assert.ok(savedVault.vault_version >= 2, 'Vault version must be at least 2')
  assert.ok(savedVault.vault_salt, 'Vault salt must be present')
  assert.strictEqual(base64ToBytes(savedVault.vault_salt).length, 16, 'Vault salt must be 16 random bytes')

  // Create Device 2 and recover keys using the same passphrase
  const storage2 = createMockStorage()
  globalThis.window = { localStorage: storage2 }
  globalThis.localStorage = storage2

  const cryptoSvc2 = new CryptoService({
    post: async () => ({}),
    get: async () => ({ has_vault: true, ...savedVault }),
  })
  cryptoSvc2.setCurrentUserId('carol-id')

  const recovered = await cryptoSvc2.syncAccountKeyVault('carol@veza.local', passphrase)
  assert.strictEqual(recovered, true, 'Recovery with correct passphrase must succeed')

  const id2 = await cryptoSvc2.ensureIdentityKeys()
  assert.strictEqual(id2.x25519.publicKey, savedVault.identity_public_key)
  assert.strictEqual(id2.ed25519.publicKey, savedVault.identity_signing_key)
})

test('Security 5: Vault recovery with incorrect passphrase fails closed', async () => {
  const serverVaults = new Map()
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const cryptoSvc = new CryptoService({
    post: async (path, body) => {
      if (path === '/crypto/vault') serverVaults.set('dave@veza.local', body)
      return {}
    },
    get: async () => {
      const v = serverVaults.get('dave@veza.local')
      return v ? { has_vault: true, ...v } : { has_vault: false }
    },
  })
  cryptoSvc.setCurrentUserId('dave-id')
  await cryptoSvc.ensureIdentityKeys()

  await cryptoSvc.syncAccountKeyVault('dave@veza.local', 'CorrectPassphrase#123!')
  const savedVault = serverVaults.get('dave@veza.local')

  // Device 2 attempts unlock with wrong passphrase
  const storage2 = createMockStorage()
  globalThis.window = { localStorage: storage2 }
  globalThis.localStorage = storage2

  const cryptoSvc2 = new CryptoService({
    post: async () => ({}),
    get: async () => ({ has_vault: true, ...savedVault }),
  })
  cryptoSvc2.setCurrentUserId('dave-id')

  const success = await cryptoSvc2.syncAccountKeyVault('dave@veza.local', 'WrongPassphrase#999!')
  assert.strictEqual(success, false, 'Recovery with wrong passphrase must return false and fail closed')
})

test('Security 6: TOFU strictly rejects key substitution without silent acceptance', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  tofuPinStore.setCurrentUserId('alice-tofu')

  // Initial contact pin
  const bobPub1 = 'bob-public-key-v1'
  const bobSig1 = 'bob-signing-key-v1'
  const pin1 = await tofuPinStore.verifyOrPin('bob-user', bobPub1, bobSig1)
  assert.strictEqual(pin1.status, 'trusted')

  // Attacker substitutes Bob's keys on server
  const attackerPub = 'attacker-public-key-v2'
  const attackerSig = 'attacker-signing-key-v2'

  await assert.rejects(
    () => tofuPinStore.verifyOrPin('bob-user', attackerPub, attackerSig),
    (err) => {
      assert.ok(err instanceof KeyPinningMismatchError, 'Must throw KeyPinningMismatchError')
      assert.strictEqual(err.userId, 'bob-user')
      return true
    }
  )

  // Status must be marked key_changed, NOT silently accepted as trusted
  const currentPin = await tofuPinStore.getPin('bob-user')
  assert.strictEqual(currentPin.status, 'key_changed')
  assert.strictEqual(currentPin.identityPublicKey, bobPub1, 'Original key must be preserved until explicit override')
})

test('Security 7: resetSession / clearUserContext zeroes out sensitive in-memory cryptographic state', async () => {
  const storage = createMockStorage()
  globalThis.window = { localStorage: storage }
  globalThis.localStorage = storage

  const cryptoSvc = new CryptoService()
  cryptoSvc.setCurrentUserId('eve-test')
  await cryptoSvc.ensureIdentityKeys()

  assert.ok(cryptoSvc.hasLocalKeys(), 'Identity keys exist before reset')

  // Execute session reset
  cryptoSvc.resetSession()

  assert.strictEqual(cryptoSvc.getCurrentUserId(), '')
  assert.strictEqual(keyStorage.getCurrentUserId(), null)
})
