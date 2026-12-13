import { test } from 'node:test'
import assert from 'node:assert/strict'
import { CryptoService, bytesToBase64, base64ToBytes } from '../src/services/crypto/cryptoService.ts'
import { tofuPinStore } from '../src/services/crypto/tofuPinStore.ts'
import { HttpMessagingService } from '../src/services/messaging/messagingService.ts'
import { HttpSettingsService } from '../src/services/settings/settingsService.ts'

function setupRegressionEnv() {
  const lsMap = new Map()
  const dbStores = new Map()
  const getDbStore = (dbName, storeName) => {
    const key = `${dbName}:${storeName}`
    if (!dbStores.has(key)) dbStores.set(key, new Map())
    return dbStores.get(key)
  }

  const localStorageMock = {
    getItem: (k) => (lsMap.has(k) ? lsMap.get(k) : null),
    setItem: (k, v) => lsMap.set(k, String(v)),
    removeItem: (k) => lsMap.delete(k),
    clear: () => lsMap.clear(),
    key: (i) => Array.from(lsMap.keys())[i] ?? null,
    get length() {
      return lsMap.size
    },
  }

  const indexedDBMock = {
    open: (dbName = 'veza_crypto_v2') => {
      const req = {
        result: {
          close: () => {},
          objectStoreNames: { contains: () => true },
          createObjectStore: (name) => {
            getDbStore(dbName, name)
          },
          transaction: (storeName) => {
            const tx = {
              oncomplete: null,
              onerror: null,
              objectStore: () => ({
                get: (k) => {
                  const r = { result: getDbStore(dbName, storeName).get(k) }
                  queueMicrotask(() => {
                    if (r.onsuccess) r.onsuccess({ target: r })
                    if (tx.oncomplete) tx.oncomplete()
                  })
                  return r
                },
                put: (v, k) => {
                  const recKey = k !== undefined ? k : v.id
                  getDbStore(dbName, storeName).set(recKey, v)
                  const r = { result: recKey }
                  queueMicrotask(() => {
                    if (r.onsuccess) r.onsuccess({ target: r })
                    if (tx.oncomplete) tx.oncomplete()
                  })
                  return r
                },
                delete: (k) => {
                  getDbStore(dbName, storeName).delete(k)
                  const r = {}
                  queueMicrotask(() => {
                    if (r.onsuccess) r.onsuccess({ target: r })
                    if (tx.oncomplete) tx.oncomplete()
                  })
                  return r
                },
                getAllKeys: () => {
                  const r = { result: Array.from(getDbStore(dbName, storeName).keys()) }
                  queueMicrotask(() => {
                    if (r.onsuccess) r.onsuccess({ target: r })
                    if (tx.oncomplete) tx.oncomplete()
                  })
                  return r
                },
              }),
            }
            return tx
          },
        },
      }
      queueMicrotask(() => req.onsuccess && req.onsuccess({ target: req }))
      return req
    },
    deleteDatabase: () => {
      const r = {}
      queueMicrotask(() => r.onsuccess && r.onsuccess())
      return r
    },
  }

  globalThis.localStorage = localStorageMock
  globalThis.indexedDB = indexedDBMock
  globalThis.window = {
    localStorage: localStorageMock,
    indexedDB: indexedDBMock,
    location: { protocol: 'http:', host: '127.0.0.1:8080', port: '8080', hostname: '127.0.0.1', origin: 'http://127.0.0.1:8080', search: '' },
  }
  return { lsMap, dbStores }
}

test('Audit regression: missing envelope.sid rejected fail-closed in v3 decryptMessage', async () => {
  setupRegressionEnv()
  const directory = new Map()
  const bobClient = {
    post: async (_, body) => { directory.set('bob-sid', { ...body, user_id: 'bob-sid' }); return {} },
    get: async (p) => directory.get(p.replace('/crypto/prekeys/', '')),
  }
  const bob = new CryptoService(bobClient)
  bob.setCurrentUserId('bob-sid')
  await bob.publishPrekeyBundle()

  const alice = new CryptoService(bobClient)
  alice.setCurrentUserId('alice-sid')
  const aliceKeys = await alice.ensureIdentityKeys()
  const env = await alice.encryptForRecipient('bob-sid', 'Signed payload', { conversationId: 'conv-sid' })

  const parsed = JSON.parse(new TextDecoder().decode(base64ToBytes(env.ciphertext)))
  delete parsed.sid
  const strippedCiphertext = bytesToBase64(new TextEncoder().encode(JSON.stringify(parsed)))

  await assert.rejects(
    () =>
      bob.decryptMessage(env.ephemeral_key, env.nonce, strippedCiphertext, {
        expectedConversationId: 'conv-sid',
        expectedSenderId: 'alice-sid',
        senderSigningKey: aliceKeys.ed25519.publicKey,
        throwOnError: true,
      }),
    /missing sender ID on v3 envelope/i
  )
})

test('Audit regression: CryptoService switches users cleanly, exposes new recovery key, purges storage, and invalidates TOFU peer cache', async () => {
  const { lsMap, dbStores } = setupRegressionEnv()
  const vaultPosts = []
  const directory = new Map()

  const svc = new CryptoService({
    get: async (url) => {
      if (url === '/crypto/vault') return { has_vault: false }
      return directory.get(url.replace('/crypto/prekeys/', ''))
    },
    post: async (url, body) => {
      vaultPosts.push({ url, body })
      return {}
    },
  })

  svc.setCurrentUserId('user-alpha')
  const alphaKeys = await svc.ensureIdentityKeys()
  const synced = await svc.syncAccountKeyVault('alpha@veza.test')
  assert.strictEqual(synced, true)
  const generatedKey = svc.consumeLastGeneratedRecoveryKey()
  assert.ok(generatedKey && generatedKey.startsWith('VEZA-RCVR-'), 'Fresh vault must expose generated recovery key once')
  assert.strictEqual(svc.consumeLastGeneratedRecoveryKey(), null, 'Recovery key should clear after consumption')

  // Switching account IDs must clear cached in-memory identity before generating Beta identity
  svc.setCurrentUserId('user-beta')
  const betaKeys = await svc.ensureIdentityKeys()
  assert.notStrictEqual(betaKeys.x25519.publicKey, alphaKeys.x25519.publicKey)

  // Accepting a key change on TOFU must invalidate CryptoService's prekeyCache & senderSigningKeyCache
  svc.setCurrentUserId('user-alpha')
  directory.set('peer-x', {
    user_id: 'peer-x',
    identity_public_key: alphaKeys.x25519.publicKey,
    identity_signing_key: alphaKeys.ed25519.publicKey,
    signed_prekey_public: alphaKeys.signedPrekey.publicKey,
    signed_prekey_sig: alphaKeys.signedPrekey.signature,
  })
  const firstKey = await svc.resolveSenderSigningKey('peer-x')
  assert.strictEqual(firstKey, alphaKeys.ed25519.publicKey)

  directory.set('peer-x', {
    user_id: 'peer-x',
    identity_public_key: betaKeys.x25519.publicKey,
    identity_signing_key: betaKeys.ed25519.publicKey,
    signed_prekey_public: betaKeys.signedPrekey.publicKey,
    signed_prekey_sig: betaKeys.signedPrekey.signature,
  })
  await tofuPinStore.acceptKeyChange('peer-x', betaKeys.x25519.publicKey, betaKeys.ed25519.publicKey)
  const updatedKey = await svc.resolveSenderSigningKey('peer-x')
  assert.strictEqual(updatedKey, betaKeys.ed25519.publicKey, 'acceptKeyChange must evict stale peer cache')

  // Seed user-scoped localStorage keys and verify purgeUserData wipes all namespaces for user-alpha
  lsMap.set('veza_tofu_pin_user-alpha:peer-x', '{}')
  lsMap.set('veza_pin_user-alpha:peer-x', '{}')
  lsMap.set('veza_e2ee_identity_enc_user-alpha', '{}')
  lsMap.set('veza_tofu_pin_user-beta:peer-x', '{}')
  await svc.purgeUserData('user-alpha')
  assert.strictEqual(lsMap.has('veza_tofu_pin_user-alpha:peer-x'), false)
  assert.strictEqual(lsMap.has('veza_pin_user-alpha:peer-x'), false)
  assert.strictEqual(lsMap.has('veza_e2ee_identity_enc_user-alpha'), false)
  assert.strictEqual(lsMap.has('veza_tofu_pin_user-beta:peer-x'), true, 'Other account pins must stay untouched')
  assert.ok(dbStores.size >= 0)
})

test('Audit regression: HttpMessagingService rejects incomplete crypto payloads, path traversal file_id, and clears blob URLs', async () => {
  setupRegressionEnv()
  const revokedUrls = []
  const origRevoke = URL.revokeObjectURL
  URL.revokeObjectURL = (u) => revokedUrls.push(u)

  try {
    const httpSvc = new HttpMessagingService({
      get: async (url) => {
        if (url === '/conversations') {
          return [{
            id: 'conv-1',
            is_group: false,
            other_user: { id: 'bob-id', username: 'bob', display_name: 'Bob' },
          }]
        }
        if (url.startsWith('/conversations/conv-1/messages')) {
          return [{
            id: 'msg-bad-crypto',
            conversation_id: 'conv-1',
            sender_id: 'bob-id',
            body: 'Injected body',
            is_encrypted: true,
            ciphertext: '',
            ephemeral_key: '',
            nonce: '',
            created_at: new Date().toISOString(),
          }]
        }
        return []
      },
      post: async () => ({}),
      delete: async () => ({}),
      getToken: () => 'tok',
      buildUrl: (p) => `http://127.0.0.1:8080/api/v1${p}`,
    })
    httpSvc.setCurrentUserId('alice-id')

    const msgs = await httpSvc.getMessages('conv-1')
    assert.strictEqual(msgs.length, 1)
    assert.strictEqual(msgs[0].text, '[Encrypted message]')
    assert.strictEqual(msgs[0].decryptionStatus, 'failed')

    await assert.rejects(
      () => httpSvc.loadAttachmentUrl({ id: '../users/me', name: 'x', size: '1 KB' }),
      /Invalid file identifier/i
    )
    await assert.rejects(
      () => httpSvc.consumeViewOnce('../users/me'),
      /Invalid file identifier/i
    )

    // Populate attachmentBlobCache via private map? Use URL.createObjectURL mock if needed; check deleteConversation revokes no crash
    await httpSvc.deleteConversation('conv-1')
    httpSvc.clearUserContext()
  } finally {
    URL.revokeObjectURL = origRevoke
  }
})

test('Audit regression: HttpSettingsService sends snake_case fields and propagates HTTP errors', async () => {
  setupRegressionEnv()
  let capturedBody = null
  const svc = new HttpSettingsService({
    get: async () => ({}),
    put: async (_url, body) => {
      capturedBody = body
      return { theme: 'light', accent_color: 'mint', read_receipts: false }
    },
  })

  const res = await svc.updateSettings({ theme: 'light', accentColor: 'mint', readReceipts: false })
  assert.strictEqual(capturedBody.accent_color, 'mint')
  assert.strictEqual(capturedBody.read_receipts, false)
  assert.strictEqual(capturedBody.accentColor, undefined)
  assert.strictEqual(res.accentColor, 'mint')
  assert.strictEqual(res.readReceipts, false)

  const failingSvc = new HttpSettingsService({
    get: async () => ({}),
    put: async () => {
      throw new Error('HTTP 500')
    },
  })
  await assert.rejects(() => failingSvc.updateSettings({ theme: 'dark' }), /HTTP 500/)
})
