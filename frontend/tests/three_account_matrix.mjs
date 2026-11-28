import test from 'node:test'
import assert from 'node:assert'
import { x25519, ed25519 } from '../node_modules/@noble/curves/ed25519.js'
import { xchacha20poly1305 } from '../node_modules/@noble/ciphers/chacha.js'
import { CryptoService, bytesToBase64, base64ToBytes } from '../src/services/crypto/cryptoService.ts'
import { tofuPinStore } from '../src/services/crypto/tofuPinStore.ts'

const BASE_URL = 'http://127.0.0.1:8080/api/v1'

function createMockStorage() {
  const store = new Map()
  return {
    getItem: (key) => store.get(key) || null,
    setItem: (key, val) => store.set(key, String(val)),
    removeItem: (key) => store.delete(key),
    clear: () => store.clear(),
  }
}

class UserClient {
  constructor(name, email, password) {
    this.name = name
    this.email = email
    this.password = password
    this.token = null
    this.id = null
    this.storage = createMockStorage()
    this.apiClient = {
      get: async (path, opts) => this.request('GET', path, null, opts),
      post: async (path, body, opts) => this.request('POST', path, body, opts),
      put: async (path, body, opts) => this.request('PUT', path, body, opts),
      patch: async (path, body, opts) => this.request('PATCH', path, body, opts),
      delete: async (path, opts) => this.request('DELETE', path, null, opts),
    }
    this.crypto = new CryptoService(this.apiClient)
  }

  async request(method, path, body, opts) {
    const url = path.startsWith('http') ? path : `${BASE_URL}${path}`
    const headers = {
      'Content-Type': 'application/json',
      ...(opts?.headers || {}),
    }
    if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`
    }

    const res = await fetch(url, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    })

    const text = await res.text()
    let data
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }

    if (!res.ok) {
      const err = new Error(`HTTP ${res.status}: ${JSON.stringify(data)}`)
      err.status = res.status
      err.data = data
      throw err
    }

    return data
  }

  activateStorage() {
    globalThis.window = { localStorage: this.storage }
    globalThis.localStorage = this.storage
  }

  async registerAndLogin() {
    this.activateStorage()

    // 1. Register
    const regRes = await this.apiClient.post('/auth/register', {
      username: this.name,
      email: this.email,
      password: this.password,
      display_name: `${this.name.charAt(0).toUpperCase() + this.name.slice(1)} Tester`,
    })

    const userId = regRes.user_id
    const otp = regRes.dev_otp
    assert.ok(userId, 'Registration returned user_id')
    assert.ok(otp, 'Dev registration returned dev_otp')

    // 2. Verify Email
    const verifyRes = await this.apiClient.post('/auth/verify-email', {
      user_id: userId,
      otp: otp,
    })

    assert.ok(verifyRes.token, 'Verify email returned token')
    this.token = verifyRes.token
    this.id = verifyRes.user.id
    this.crypto.setCurrentUserId(this.id)
    this.storage.setItem('veza_user_id', this.id)
  }

  async setupKeys() {
    this.activateStorage()
    await this.crypto.ensureIdentityKeys()
    await this.crypto.publishPrekeyBundle()

    const status = await this.apiClient.get('/crypto/identity/status')
    assert.strictEqual(status.has_registered_identity, true)
    assert.strictEqual(status.one_time_prekeys_remaining, 10)
  }
}

test('THREE-ACCOUNT 6-WAY E2EE INTEGRATION MATRIX (Alice, Bob, Charlie)', async (t) => {
  const ts = Date.now()
  const alice = new UserClient(`alice_${ts}`, `alice_${ts}@veza.local`, 'Password123!')
  const bob = new UserClient(`bob_${ts}`, `bob_${ts}@veza.local`, 'Password123!')
  const charlie = new UserClient(`charlie_${ts}`, `charlie_${ts}@veza.local`, 'Password123!')

  await t.test('Step 1: Register and Authenticate Alice, Bob, and Charlie', async () => {
    await alice.registerAndLogin()
    await bob.registerAndLogin()
    await charlie.registerAndLogin()

    assert.ok(alice.id)
    assert.ok(bob.id)
    assert.ok(charlie.id)
  })

  await t.test('Step 2: Generate & Publish E2EE Cryptographic Bundles', async () => {
    await alice.setupKeys()
    await bob.setupKeys()
    await charlie.setupKeys()
  })

  let convAB, convAC, convBC

  await t.test('Step 3: Establish Multi-Party Conversation Channels', async () => {
    alice.activateStorage()
    const resAB = await alice.apiClient.post('/conversations', { user_id: bob.id })
    convAB = resAB.id
    assert.ok(convAB, 'Conversation A-B created')

    const resAC = await alice.apiClient.post('/conversations', { user_id: charlie.id })
    convAC = resAC.id
    assert.ok(convAC, 'Conversation A-C created')

    bob.activateStorage()
    const resBC = await bob.apiClient.post('/conversations', { user_id: charlie.id })
    convBC = resBC.id
    assert.ok(convBC, 'Conversation B-C created')
  })

  // 6-Way Directional Messaging Matrix Test
  const testMessageMatrix = async (sender, recipient, convId, plaintext) => {
    // 1. Sender encrypts client-side
    sender.activateStorage()
    const encrypted = await sender.crypto.encryptForRecipient(recipient.id, plaintext, {
      conversationId: String(convId),
    })

    // 2. Sender dispatches ciphertext to backend
    const sentMsg = await sender.apiClient.post(`/conversations/${convId}/messages`, {
      is_encrypted: true,
      ciphertext: encrypted.ciphertext,
      ephemeral_key: encrypted.ephemeral_key,
      nonce: encrypted.nonce,
    })
    assert.ok(sentMsg.id, 'Message stored in backend DB')

    // 3. Recipient retrieves messages from backend
    recipient.activateStorage()
    const msgsRes = await recipient.apiClient.get(`/conversations/${convId}/messages`)
    const rawList = Array.isArray(msgsRes) ? msgsRes : (msgsRes.messages || [])
    const received = rawList.find((m) => m.id === sentMsg.id)
    assert.ok(received, 'Recipient retrieved message')

    // 4. Recipient decrypts client-side using zero-knowledge keys
    const decrypted = await recipient.crypto.decryptMessage(
      received.ephemeral_key,
      received.nonce,
      received.ciphertext,
      {
        expectedConversationId: String(convId),
        expectedSenderId: sender.id,
        throwOnError: true,
      }
    )

    // 5. Assert byte-for-byte fidelity and zero decryption errors
    assert.strictEqual(decrypted, plaintext, `Decryption byte match: ${sender.name} -> ${recipient.name}`)
  }

  await t.test('Step 4.1: Direction 1 — Alice -> Bob', async () => {
    await testMessageMatrix(alice, bob, convAB, 'Hello Bob! This is Alice over encrypted channel.')
  })

  await t.test('Step 4.2: Direction 2 — Bob -> Alice', async () => {
    await testMessageMatrix(bob, alice, convAB, 'Greetings Alice! Decryption confirmed on my end.')
  })

  await t.test('Step 4.3: Direction 3 — Alice -> Charlie', async () => {
    await testMessageMatrix(alice, charlie, convAC, 'Charlie, link A-to-C is active and authenticated.')
  })

  await t.test('Step 4.4: Direction 4 — Charlie -> Alice', async () => {
    await testMessageMatrix(charlie, alice, convAC, 'Acknowledged Alice. Zero-knowledge channel verified.')
  })

  await t.test('Step 4.5: Direction 5 — Bob -> Charlie', async () => {
    await testMessageMatrix(bob, charlie, convBC, 'Charlie, testing peer link B-to-C.')
  })

  await t.test('Step 4.6: Direction 6 — Charlie -> Bob', async () => {
    await testMessageMatrix(charlie, bob, convBC, 'Bob, all 6 directional links are fully operational!')
  })

  await t.test('Step 5: Voice Message Envelope Encryption & Delivery', async () => {
    alice.activateStorage()
    const voiceEnvelope = JSON.stringify({
      type: 'voice',
      duration: 7.8,
      mime_type: 'audio/webm; codecs=opus',
      waveform: [0.12, 0.45, 0.88, 0.95, 0.62, 0.31, 0.15],
      storage_key: 'github-proxy-enc-voice-001.bin',
    })

    const encVoice = await alice.crypto.encryptForRecipient(bob.id, voiceEnvelope, {
      conversationId: String(convAB),
    })

    const sentVoice = await alice.apiClient.post(`/conversations/${convAB}/messages`, {
      is_encrypted: true,
      ciphertext: encVoice.ciphertext,
      ephemeral_key: encVoice.ephemeral_key,
      nonce: encVoice.nonce,
    })

    bob.activateStorage()
    const msgsRes = await bob.apiClient.get(`/conversations/${convAB}/messages`)
    const rawList = Array.isArray(msgsRes) ? msgsRes : (msgsRes.messages || [])
    const receivedVoice = rawList.find((m) => m.id === sentVoice.id)
    assert.ok(receivedVoice)

    const decVoiceText = await bob.crypto.decryptMessage(
      receivedVoice.ephemeral_key,
      receivedVoice.nonce,
      receivedVoice.ciphertext,
      {
        expectedConversationId: String(convAB),
        expectedSenderId: alice.id,
        throwOnError: true,
      }
    )

    const decVoiceData = JSON.parse(decVoiceText)
    assert.strictEqual(decVoiceData.type, 'voice')
    assert.strictEqual(decVoiceData.duration, 7.8)
    assert.strictEqual(decVoiceData.waveform.length, 7)
  })

  await t.test('Step 6: Commutative Safety Number Verification', async () => {
    alice.activateStorage()
    const snAB_AliceView = await tofuPinStore.calculateSafetyNumber(
      {
        userId: alice.id,
        identityPublicKey: alice.crypto.identity.x25519.publicKey,
        identitySigningKey: alice.crypto.identity.ed25519.publicKey,
      },
      {
        userId: bob.id,
        identityPublicKey: bob.crypto.identity.x25519.publicKey,
        identitySigningKey: bob.crypto.identity.ed25519.publicKey,
      }
    )

    bob.activateStorage()
    const snAB_BobView = await tofuPinStore.calculateSafetyNumber(
      {
        userId: bob.id,
        identityPublicKey: bob.crypto.identity.x25519.publicKey,
        identitySigningKey: bob.crypto.identity.ed25519.publicKey,
      },
      {
        userId: alice.id,
        identityPublicKey: alice.crypto.identity.x25519.publicKey,
        identitySigningKey: alice.crypto.identity.ed25519.publicKey,
      }
    )

    assert.strictEqual(snAB_AliceView, snAB_BobView, 'Safety number is commutative (Alice view == Bob view)')
    assert.strictEqual(snAB_AliceView.replace(/\s+/g, '').length, 12, 'Safety number contains 12 digits')

    charlie.activateStorage()
    const snAC_CharlieView = await tofuPinStore.calculateSafetyNumber(
      {
        userId: charlie.id,
        identityPublicKey: charlie.crypto.identity.x25519.publicKey,
        identitySigningKey: charlie.crypto.identity.ed25519.publicKey,
      },
      {
        userId: alice.id,
        identityPublicKey: alice.crypto.identity.x25519.publicKey,
        identitySigningKey: alice.crypto.identity.ed25519.publicKey,
      }
    )
    assert.notStrictEqual(snAB_AliceView, snAC_CharlieView, 'Safety numbers differ across distinct contact pairs')
  })

  await t.test('Step 7: Profile Updates (Bio & Display Name) Persistence', async () => {
    alice.activateStorage()
    const updatedProfile = await alice.apiClient.patch('/users/me', {
      display_name: 'Alice Vanguard',
      tagline: 'Lead Security Engineer @ VEZA',
    })

    assert.strictEqual(updatedProfile.display_name, 'Alice Vanguard')
    assert.strictEqual(updatedProfile.tagline, 'Lead Security Engineer @ VEZA')

    // Bob views Alice profile
    bob.activateStorage()
    const alicePublicProfile = await bob.apiClient.get(`/users/${alice.id}`)
    assert.strictEqual(alicePublicProfile.display_name, 'Alice Vanguard')
    assert.strictEqual(alicePublicProfile.tagline, 'Lead Security Engineer @ VEZA')
  })

  await t.test('Step 8: User Settings Persistence', async () => {
    charlie.activateStorage()
    const updatedSettings = await charlie.apiClient.put('/settings', {
      theme: 'light',
      notification_sound: false,
      read_receipts: true,
      chat_animations: false,
    })

    assert.strictEqual(updatedSettings.theme, 'light')
    assert.strictEqual(updatedSettings.read_receipts, true)
    assert.strictEqual(updatedSettings.chat_animations, false)

    const fetchedSettings = await charlie.apiClient.get('/settings')
    assert.strictEqual(fetchedSettings.theme, 'light')
    assert.strictEqual(fetchedSettings.read_receipts, true)
  })

  await t.test('Step 9: Prekey Peek vs Burn Verification', async () => {
    // Bob should have consumed 1 OTPK from Alice (text), 1 from Charlie (text), and 1 from Alice (voice) = 3 total consumed
    bob.activateStorage()
    const status = await bob.apiClient.get('/crypto/identity/status')
    assert.strictEqual(status.one_time_prekeys_remaining, 7, 'Bob consumed exactly 3 OTPKs (2 from Alice, 1 from Charlie)')

    // A peek request must NOT decrement OTPKs
    const bundlePeek = await alice.apiClient.get(`/crypto/prekeys/${bob.id}?peek=true`)
    assert.ok(bundlePeek.identity_signing_key)

    const statusAfterPeek = await bob.apiClient.get('/crypto/identity/status')
    assert.strictEqual(statusAfterPeek.one_time_prekeys_remaining, 7, 'Peek request did not burn any OTPKs')
  })
})
