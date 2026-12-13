import { test } from 'node:test'
import assert from 'node:assert'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js'
import { pbkdf2 } from '@noble/hashes/pbkdf2.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { KeyStorage, bytesToBase64, deriveWebAuthnPrfKey, isWebAuthnPrfSupported } from '../src/services/crypto/keyStorage.ts'
import { CryptoService } from '../src/services/crypto/cryptoService.ts'
import { DiscoverService } from '../src/services/discover/discoverService.ts'
import { WebSocketRealtimeService } from '../src/services/events/realtimeService.ts'
import { SearchService } from '../src/services/search/searchService.ts'
import { HttpMessagingService, MockMessagingService } from '../src/services/messaging/messagingService.ts'

function setupMockBrowserEnv() {
  const lsStore = new Map()
  const dbStores = new Map()
  const getDbStore = (dbName, storeName) => {
    const key = `${dbName}:${storeName}`
    if (!dbStores.has(key)) dbStores.set(key, new Map())
    return dbStores.get(key)
  }

  globalThis.window = globalThis.window || {}
  globalThis.localStorage = {
    getItem: (k) => lsStore.get(k) || null,
    setItem: (k, v) => lsStore.set(k, String(v)),
    removeItem: (k) => lsStore.delete(k),
    clear: () => lsStore.clear(),
  }
  globalThis.window.localStorage = globalThis.localStorage
  globalThis.window.location = { protocol: 'http:', host: '127.0.0.1:8080', port: '8080', hostname: '127.0.0.1', search: '' }
  globalThis.indexedDB = {
    open: (dbName = 'default') => {
      const req = {
        result: {
          close: () => {},
          objectStoreNames: { contains: () => true },
          createObjectStore: (name) => { getDbStore(dbName, name) },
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
                  const store = getDbStore(dbName, storeName)
                  const recKey = k !== undefined ? k : v.id
                  store.set(recKey, v)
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
                openCursor: () => {
                  const store = getDbStore(dbName, storeName)
                  const entries = Array.from(store.entries())
                  let idx = 0
                  const cursorReq = {}
                  const step = () => {
                    queueMicrotask(() => {
                      if (idx < entries.length) {
                        const [k, v] = entries[idx++]
                        const cursor = {
                          value: v,
                          delete: () => { store.delete(k) },
                          continue: step,
                        }
                        cursorReq.result = cursor
                        if (cursorReq.onsuccess) cursorReq.onsuccess({ target: cursorReq })
                      } else {
                        cursorReq.result = null
                        if (cursorReq.onsuccess) cursorReq.onsuccess({ target: cursorReq })
                        if (tx.oncomplete) tx.oncomplete()
                      }
                    })
                  }
                  step()
                  return cursorReq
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
    deleteDatabase: (dbName) => {
      for (const key of Array.from(dbStores.keys())) {
        if (key.startsWith(`${dbName}:`)) dbStores.delete(key)
      }
      const r = {}
      queueMicrotask(() => r.onsuccess && r.onsuccess())
      return r
    },
  }
  globalThis.window.indexedDB = globalThis.indexedDB
  return { getDbStore }
}

function generateValidIdentity(ownerUserId) {
  const xPriv = crypto.getRandomValues(new Uint8Array(32))
  const xPub = x25519.getPublicKey(xPriv)
  const edPriv = crypto.getRandomValues(new Uint8Array(32))
  const edPub = ed25519.getPublicKey(edPriv)
  const spkPriv = crypto.getRandomValues(new Uint8Array(32))
  const spkPub = x25519.getPublicKey(spkPriv)
  const spkSig = ed25519.sign(spkPub, edPriv)
  return {
    ownerUserId,
    x25519: { privateKey: bytesToBase64(xPriv), publicKey: bytesToBase64(xPub) },
    ed25519: { privateKey: bytesToBase64(edPriv), publicKey: bytesToBase64(edPub) },
    signedPrekey: {
      privateKey: bytesToBase64(spkPriv),
      publicKey: bytesToBase64(spkPub),
      signature: bytesToBase64(spkSig),
    },
  }
}

function createBackupFromIdentity(identity, passphrase, overrideOwnerUserId) {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const nonce = crypto.getRandomValues(new Uint8Array(24))
  const derivedKey = pbkdf2(sha256, new TextEncoder().encode(passphrase), salt, { c: 600000, dkLen: 32 })
  const payload = JSON.stringify({
    version: 2,
    iterations: 1000,
    exportedAt: Date.now(),
    ownerUserId: overrideOwnerUserId !== undefined ? overrideOwnerUserId : identity.ownerUserId,
    identity,
  })
  const ct = xchacha20poly1305(derivedKey, nonce).encrypt(new TextEncoder().encode(payload))
  return `VEZA-BACKUP-v2:${bytesToBase64(salt)}:${bytesToBase64(nonce)}:${bytesToBase64(ct)}`
}

test('VEZA-008: KeyStorage validates signedPrekey derivation, signature, and backup ownership binding', async () => {
  setupMockBrowserEnv()
  const storage = new KeyStorage()
  const aliceId = 'alice-user-1111'
  const bobId = 'bob-user-2222'
  const passphrase = 'correct-horse-battery-staple'

  const validAlice = generateValidIdentity(aliceId)
  await storage.saveIdentity(validAlice, aliceId)

  // 1. Export & restore by rightful owner succeeds
  const backup = await storage.exportKeyBackup(passphrase, { userId: aliceId })
  const restored = await storage.restoreKeyBackup(backup, passphrase, aliceId)
  assert.strictEqual(restored.x25519.publicKey, validAlice.x25519.publicKey)

  // 2. Restoring Alice's backup into Bob's account MUST FAIL
  await assert.rejects(
    () => storage.restoreKeyBackup(backup, passphrase, bobId),
    /ownership mismatch/i
  )

  // 3. Restoring unowned backup into authenticated account MUST FAIL
  const unownedIdentity = generateValidIdentity(undefined)
  delete unownedIdentity.ownerUserId
  const unownedBackup = createBackupFromIdentity(unownedIdentity, passphrase, '')
  await assert.rejects(
    () => storage.restoreKeyBackup(unownedBackup, passphrase, bobId),
    /ownership mismatch/i
  )

  // 4. Tampered signedPrekey privateKey (does not match publicKey) rejected on BOTH saveIdentity and restoreKeyBackup
  const tamperedSpkPriv = generateValidIdentity(aliceId)
  tamperedSpkPriv.signedPrekey.privateKey = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)))
  await assert.rejects(
    () => storage.saveIdentity(tamperedSpkPriv, aliceId),
    /signed prekey public key does not match private key/i
  )
  const tamperedSpkBackup = createBackupFromIdentity(tamperedSpkPriv, passphrase, aliceId)
  await assert.rejects(
    () => storage.restoreKeyBackup(tamperedSpkBackup, passphrase, aliceId),
    /signed prekey public key does not match private key/i
  )

  // 5. Invalid Ed25519 SPK signature rejected on saveIdentity too
  const badSig = generateValidIdentity(aliceId)
  badSig.signedPrekey.signature = bytesToBase64(crypto.getRandomValues(new Uint8Array(64)))
  await assert.rejects(
    () => storage.saveIdentity(badSig, aliceId),
    /signed prekey signature is invalid/i
  )

  // 6. ADV-004: Omitting userId argument MUST still enforce active namespace/account ownership
  const validBob = generateValidIdentity(bobId)
  await storage.saveIdentity(validBob, bobId)

  storage.setCurrentUserId(bobId)
  await assert.rejects(
    () => storage.restoreKeyBackup(backup, passphrase),
    /ownership mismatch/i
  )
  // Bob's existing key must remain completely intact after rejected restore
  const bobAfter = await storage.loadIdentity(bobId)
  assert.strictEqual(bobAfter.x25519.publicKey, validBob.x25519.publicKey)

  // 7. ADV-004: Fresh KeyStorage reading veza_user_id from localStorage with omitted userId MUST reject Alice's backup
  const lsStorage = new KeyStorage()
  globalThis.localStorage.setItem('veza_user_id', bobId)
  await assert.rejects(
    () => lsStorage.restoreKeyBackup(backup, passphrase),
    /ownership mismatch/i
  )

  // 8. ADV-004: Unscoped ('global') context cannot import an account-bound backup without matching userId
  globalThis.localStorage.removeItem('veza_user_id')
  const anonStorage = new KeyStorage()
  await assert.rejects(
    () => anonStorage.restoreKeyBackup(backup, passphrase),
    /ownership mismatch/i
  )

  // 9. ADV-004: Conflicting outer vs inner ownerUserId in decrypted payload MUST reject
  const conflictBackup = createBackupFromIdentity(generateValidIdentity(aliceId), passphrase, bobId)
  await assert.rejects(
    () => storage.restoreKeyBackup(conflictBackup, passphrase, bobId),
    /ownership mismatch/i
  )
})

test('WebAuthn PRF helper returns null honestly instead of fake salt digest', async () => {
  const supported = await isWebAuthnPrfSupported()
  const key = await deriveWebAuthnPrfKey(new Uint8Array(32))
  assert.strictEqual(supported, false)
  assert.strictEqual(key, null)
})

test('DiscoverService does not inject mock data in production mode on error or empty response', async () => {
  const failingClient = {
    get: async () => { throw new Error('network outage') },
    buildUrl: (p) => p,
  }
  const prodDiscover = new DiscoverService(failingClient, false)
  await assert.rejects(() => prodDiscover.getPeople(), /network outage/)
  await assert.rejects(() => prodDiscover.getGroups(), /network outage/)
  await assert.rejects(() => prodDiscover.search('alice'), /network outage/)

  const emptyClient = {
    get: async (url) => (url.includes('/discover/search') ? { people: [], groups: [] } : []),
    buildUrl: (p) => p,
  }
  const prodEmptyDiscover = new DiscoverService(emptyClient, false)
  assert.deepStrictEqual(await prodEmptyDiscover.getPeople(), [])
  assert.deepStrictEqual(await prodEmptyDiscover.getGroups(), [])
  assert.deepStrictEqual(await prodEmptyDiscover.search('alice'), { people: [], groups: [] })
})

test('Phase 2B: CryptoService reads prekey bundle over safe GET unless consume=true', async () => {
  setupMockBrowserEnv()
  const calls = []
  const edPriv = crypto.getRandomValues(new Uint8Array(32))
  const edPub = ed25519.getPublicKey(edPriv)
  const spkPriv = crypto.getRandomValues(new Uint8Array(32))
  const spkPub = x25519.getPublicKey(spkPriv)
  const spkSig = ed25519.sign(spkPub, edPriv)
  const idPub = x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)))

  const fakeBundle = {
    user_id: 'target-user-1',
    identity_public_key: bytesToBase64(idPub),
    identity_signing_key: bytesToBase64(edPub),
    signed_prekey_public: bytesToBase64(spkPub),
    signed_prekey_sig: bytesToBase64(spkSig),
  }

  const fakeClient = {
    get: async (url) => {
      calls.push({ method: 'GET', url })
      return fakeBundle
    },
    post: async (url) => {
      calls.push({ method: 'POST', url })
      return { ...fakeBundle, one_time_prekey: bytesToBase64(crypto.getRandomValues(new Uint8Array(32))) }
    },
  }

  const svc = new CryptoService(fakeClient)
  await svc.getAuthenticatedPrekeyBundle('target-user-1')
  assert.deepStrictEqual(calls[0], { method: 'GET', url: '/crypto/prekeys/target-user-1' })

  await svc.getAuthenticatedPrekeyBundle('target-user-1', { consume: true })
  assert.deepStrictEqual(calls[1], { method: 'POST', url: '/crypto/prekeys/target-user-1/claim' })
})

test('WebSocketRealtimeService stops reconnecting on HTTP/WS 4401 and dispatches veza:unauthorized', async () => {
  setupMockBrowserEnv()
  const events = []
  globalThis.window.dispatchEvent = (evt) => events.push(evt)

  let fakeSocketInstance = null
  globalThis.WebSocket = class FakeWS {
    static OPEN = 1
    static CONNECTING = 0
    constructor(url) {
      this.url = url
      this.readyState = 1
      fakeSocketInstance = this
    }
    close() {}
  }

  const svc = new WebSocketRealtimeService('ws://127.0.0.1:8080/api/v1/ws', {
    post: async () => ({ ticket: 't-123' }),
  })
  try {
    await svc.connect()
    assert.ok(fakeSocketInstance, 'WebSocket should connect')

    const expiredEvents = []
    svc.on('message.expired', (p) => expiredEvents.push(p))
    fakeSocketInstance.onmessage({ data: JSON.stringify({ type: 'message.expired', payload: { conversation_id: 'c1', message_id: 'm1' } }) })
    fakeSocketInstance.onmessage({ data: JSON.stringify({ type: 'message.expired', payload: {} }) })
    assert.strictEqual(expiredEvents.length, 1)

    fakeSocketInstance.onclose({ code: 4401, reason: 'session_revoked' })
    assert.strictEqual(events.length, 1)
    assert.strictEqual(events[0].type, 'veza:unauthorized')
  } finally {
    svc.disconnect()
  }
})

test('ADV-001: View-once media uses consume grant header, skips blob cache, and blocks forwarding', async () => {
  setupMockBrowserEnv()
  const mockSvc = new MockMessagingService()
  await assert.rejects(
    () => mockSvc.forwardMessage('c-target', {
      id: 'm-vo-1',
      conversationId: 'c-src',
      text: 'secret-photo.jpg',
      time: '12:00',
      mine: false,
      read: true,
      isViewOnce: true,
      attachment: true,
      attachmentDetails: { id: 'f-vo-1', name: 'secret-photo.jpg', size: '1 KB', isViewOnce: true },
    }),
    /view-once media cannot be forwarded/i
  )

  const seenFetches = []
  const origFetch = globalThis.fetch
  const origCreateObjURL = URL.createObjectURL
  globalThis.fetch = async (url, init) => {
    seenFetches.push({ url, headers: init?.headers || {} })
    return {
      ok: true,
      status: 200,
      blob: async () => new Blob(['secret-binary'], { type: 'image/png' }),
    }
  }
  URL.createObjectURL = () => 'blob:transient-view-once'
  try {
    const httpSvc = new HttpMessagingService({
      post: async (path) => {
        assert.strictEqual(path, '/files/file-vo-42/consume')
        return { status: 'consumed', file_id: 'file-vo-42', download_grant: 'grant-xyz-999' }
      },
      getToken: () => 'tok-123',
      buildUrl: (p) => `http://127.0.0.1:8080/api/v1${p}`,
    })

    await assert.rejects(
      () => httpSvc.forwardMessage('c-target', {
        id: 'm-vo-2',
        conversationId: 'c-src',
        text: 'secret.png',
        time: '12:00',
        mine: false,
        read: true,
        isViewOnce: true,
      }),
      /view-once media cannot be forwarded/i
    )

    const { downloadGrant } = await httpSvc.consumeViewOnce('file-vo-42')
    assert.strictEqual(downloadGrant, 'grant-xyz-999')

    const details = { id: 'file-vo-42', name: 'secret.png', size: '1 KB', mimeType: 'image/png', isViewOnce: true }
    const url1 = await httpSvc.loadAttachmentUrl(details, { viewOnceGrant: downloadGrant, skipCache: true })
    assert.strictEqual(url1, 'blob:transient-view-once')
    assert.strictEqual(details.url, undefined) // must NOT persist into attachment details
    assert.strictEqual(seenFetches.length, 1)
    assert.strictEqual(seenFetches[0].headers['X-Veza-View-Once-Grant'], 'grant-xyz-999')

    // Second call must NOT serve a cached blob URL for view-once media
    await httpSvc.loadAttachmentUrl(details, { viewOnceGrant: 'grant-2', skipCache: true })
    assert.strictEqual(seenFetches.length, 2)
  } finally {
    globalThis.fetch = origFetch
    URL.createObjectURL = origCreateObjURL
  }
})

test('ADV-005: SearchService excludes and purges expired disappearing messages including legacy records', async () => {
  const { getDbStore } = setupMockBrowserEnv()
  const search = new SearchService()
  const userId = 'adv005-user-1'
  search.setCurrentUserId(userId)

  const pastISO = new Date(Date.now() - 60_000).toISOString()
  const futureISO = new Date(Date.now() + 300_000).toISOString()

  // 1. Index active disappearing message and already-expired disappearing message
  await search.indexMessage({
    id: 'msg-active-1',
    conversationId: 'conv-1',
    senderId: userId,
    text: 'ephemeral active secret phrase',
    time: new Date().toISOString(),
    mine: true,
    read: true,
    expiresAt: futureISO,
  })
  await search.indexMessage({
    id: 'msg-expired-on-index',
    conversationId: 'conv-1',
    senderId: userId,
    text: 'ephemeral already expired secret phrase',
    time: new Date().toISOString(),
    mine: true,
    read: true,
    expiresAt: pastISO,
  })

  // 2. Simulate legacy IndexedDB record lacking top-level expiresAtMs AND a newly expired record stored while valid
  const store = getDbStore(`veza_search_index_${encodeURIComponent(userId).replace(/%/g, '_')}`, 'messages')
  store.set('msg-legacy-expired', {
    id: 'msg-legacy-expired',
    userId,
    conversationId: 'conv-1',
    senderId: userId,
    text: 'ephemeral legacy expired secret phrase',
    tokens: ['ephemeral', 'legacy', 'expired', 'secret', 'phrase'],
    time: pastISO,
    timestamp: Date.now() - 60_000,
    mine: false,
    hasAttachment: false,
    isVoice: false,
    isViewOnce: false,
    isPinned: false,
    mediaType: 'none',
    raw: {
      id: 'msg-legacy-expired',
      conversationId: 'conv-1',
      text: 'ephemeral legacy expired secret phrase',
      time: '12:00',
      mine: false,
      read: true,
      expiresAt: pastISO,
    },
  })

  // Search must return ONLY active message AND physically delete expired/legacy rows from IndexedDB
  const hits = await search.search('ephemeral')
  assert.strictEqual(hits.length, 1)
  assert.strictEqual(hits[0].id, 'msg-active-1')
  assert.strictEqual(store.has('msg-expired-on-index'), false)
  assert.strictEqual(store.has('msg-legacy-expired'), false)

  // 3. Message expires after indexing while browser idle -> explicit purgeExpired() deletes it without running search
  store.set('msg-post-index-expired', {
    id: 'msg-post-index-expired',
    userId,
    conversationId: 'conv-1',
    senderId: userId,
    text: 'ephemeral became expired later',
    tokens: ['ephemeral', 'became', 'expired', 'later'],
    time: new Date().toISOString(),
    timestamp: Date.now(),
    expiresAt: pastISO,
    expiresAtMs: Date.now() - 5_000,
    mine: true,
    hasAttachment: false,
    isVoice: false,
    isViewOnce: false,
    isPinned: false,
    mediaType: 'none',
    raw: {
      id: 'msg-post-index-expired',
      conversationId: 'conv-1',
      text: 'ephemeral became expired later',
      time: '12:00',
      mine: true,
      read: true,
      expiresAt: pastISO,
    },
  })
  const purgedCount = await search.purgeExpired()
  assert.strictEqual(purgedCount, 1)
  assert.strictEqual(store.has('msg-post-index-expired'), false)
  assert.strictEqual(store.has('msg-active-1'), true)
})

test('Priority 5: MessageBubble and App enforce view-once message immutability in edit UI', () => {
  const dir = path.dirname(fileURLToPath(import.meta.url))
  const bubbleSrc = fs.readFileSync(path.join(dir, '../src/features/messaging/MessageBubble.tsx'), 'utf8')
  const appSrc = fs.readFileSync(path.join(dir, '../src/app/App.tsx'), 'utf8')

  assert.match(bubbleSrc, /isMine && onEdit && !isDeleted && !message\.isVoice && !isViewOnceMedia/)
  assert.match(appSrc, /if\s*\(\s*msg\.isViewOnce\s*\|\|\s*msg\.attachmentDetails\?\.isViewOnce\s*\)\s*return/)
})
