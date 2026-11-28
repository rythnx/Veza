import test from 'node:test'
import assert from 'node:assert/strict'
import { MockAuthService, HttpAuthService } from '../src/services/auth/authService.ts'
import { cryptoService } from '../src/services/crypto/cryptoService.ts'
import { searchService } from '../src/services/search/searchService.ts'
import { ApiClient } from '../src/services/api/apiClient.ts'
import {
  idbSet,
  idbGet,
  STORE_IDENTITIES,
  STORE_CONTENT_KEYS,
  STORE_TOFU_PINS,
} from '../src/services/crypto/cryptoDb.ts'

function createMockWindow() {
  const storageMap = new Map()
  return {
    storageMap,
    windowObj: {
      location: { hostname: 'localhost', protocol: 'http:' },
      localStorage: {
        getItem: (k) => storageMap.get(k) ?? null,
        setItem: (k, v) => storageMap.set(k, v),
        removeItem: (k) => storageMap.delete(k),
        get length() { return storageMap.size },
        key: (i) => Array.from(storageMap.keys())[i] ?? null,
      },
    },
  }
}

test('L-06: MockAuthService.deleteAccount enforces password and DELETE confirmation', async () => {
  const auth = new MockAuthService()
  await assert.rejects(() => auth.deleteAccount('', 'DELETE'), /password/i)
  await assert.rejects(() => auth.deleteAccount('secret', 'delete'), /DELETE/)
  const res = await auth.deleteAccount('secret', 'DELETE')
  assert.equal(res.status, 'deletion_requested')
  assert.ok(res.operation_id)
})

test('L-06: HttpAuthService.deleteAccount sends DELETE /account with credentials and clears local user ID', async () => {
  const calls = []
  const origFetch = globalThis.fetch
  const origWindow = globalThis.window
  const origLS = globalThis.localStorage
  const { storageMap, windowObj } = createMockWindow()
  storageMap.set('veza_user_id', 'user-123')
  storageMap.set('veza_token', 'legacy-tok')
  storageMap.set('veza_other_setting', 'keep')
  globalThis.window = windowObj
  globalThis.localStorage = windowObj.localStorage
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init })
    return new Response(
      JSON.stringify({
        operation_id: 'op-123',
        status: 'deletion_requested',
        message: 'Account deletion accepted.',
      }),
      { status: 202, headers: { 'Content-Type': 'application/json' } }
    )
  }

  try {
    const client = new ApiClient('http://localhost:8080/api/v1')
    const httpAuth = new HttpAuthService(client)
    const res = await httpAuth.deleteAccount('MyPass#1', 'DELETE')

    assert.equal(res.operation_id, 'op-123')
    assert.equal(res.status, 'deletion_requested')
    assert.equal(calls.length, 1)
    assert.equal(calls[0].url, 'http://localhost:8080/api/v1/account')
    assert.equal(calls[0].init.method, 'DELETE')
    assert.equal(calls[0].init.credentials, 'include')
    assert.deepEqual(JSON.parse(calls[0].init.body), { password: 'MyPass#1', confirmation: 'DELETE' })
    assert.equal(storageMap.has('veza_user_id'), false)
    assert.equal(storageMap.has('veza_token'), false)
    assert.equal(storageMap.get('veza_other_setting'), 'keep')
  } finally {
    globalThis.fetch = origFetch
    globalThis.window = origWindow
    globalThis.localStorage = origLS
  }
})

test('L-06: cryptoService.purgeUserData erases only target user keys and preserves other accounts', async () => {
  const origWindow = globalThis.window
  const origLS = globalThis.localStorage
  const { windowObj } = createMockWindow()
  globalThis.window = windowObj
  globalThis.localStorage = windowObj.localStorage

  try {
    await idbSet(STORE_IDENTITIES, 'userA:identity', { pub: 'A' })
    await idbSet(STORE_CONTENT_KEYS, 'userA:msg1', { k: '1' })
    await idbSet(STORE_TOFU_PINS, 'userA:contact1', { pin: 'A' })

    await idbSet(STORE_IDENTITIES, 'userB:identity', { pub: 'B' })
    await idbSet(STORE_CONTENT_KEYS, 'userB:msg1', { k: '2' })

    await cryptoService.purgeUserData('userA')

    assert.equal(await idbGet(STORE_IDENTITIES, 'userA:identity'), null)
    assert.equal(await idbGet(STORE_CONTENT_KEYS, 'userA:msg1'), null)
    assert.equal(await idbGet(STORE_TOFU_PINS, 'userA:contact1'), null)

    assert.deepEqual(await idbGet(STORE_IDENTITIES, 'userB:identity'), { pub: 'B' })
    assert.deepEqual(await idbGet(STORE_CONTENT_KEYS, 'userB:msg1'), { k: '2' })
  } finally {
    globalThis.window = origWindow
    globalThis.localStorage = origLS
  }
})

test('L-06: searchService.purgeUserDatabase clears user context cleanly', async () => {
  searchService.setCurrentUserId('user-search-del')
  await searchService.purgeUserDatabase('user-search-del')
  assert.equal(searchService.getCurrentUserId(), null)
})
