import { test } from 'node:test'
import assert from 'node:assert/strict'
import { HttpMessagingService } from '../src/services/messaging/messagingService.ts'
import { ApiClient } from '../src/services/api/apiClient.ts'

// Polyfill window / location for Node environment
if (typeof globalThis.window === 'undefined') {
  const mockStorage = {
    getItem: () => null,
    setItem: () => {},
    removeItem: () => {},
  }
  globalThis.window = {
    location: {
      hostname: 'localhost',
      protocol: 'http:',
      host: 'localhost:8080',
      origin: 'http://localhost:8080',
    },
    localStorage: mockStorage,
  }
  globalThis.localStorage = mockStorage
}

// ─────────────────────────────────────────────────────────────────────────────
// Verification: Frontend Pagination Compound Cursor Serialization
// ─────────────────────────────────────────────────────────────────────────────

test('Pagination Remediation: messagingService.getMessages accepts and sends compound cursor (before + before_id)', async () => {
  let requestedUrls = []

  // Mock ApiClient to capture the exact URL requested by getMessages
  const mockClient = new ApiClient('http://localhost:8080/api/v1')
  mockClient.get = async (url) => {
    requestedUrls.push(url)
    if (url === '/conversations') return []
    return []
  }

  const service = new HttpMessagingService(mockClient)

  // 1. Baseline: Call without pagination options
  await service.getMessages('test-conv-1')
  assert.ok(requestedUrls.includes('/conversations/test-conv-1/messages'))

  // 2. Backward Compatibility: Call with timestamp-only cursor
  requestedUrls = []
  await service.getMessages('test-conv-1', {
    limit: 20,
    before: '2026-11-15T14:00:00.000Z',
  })
  const msgUrlWithBefore = requestedUrls.find((u) => u.startsWith('/conversations/test-conv-1/messages'))
  assert.ok(msgUrlWithBefore)
  const urlObj1 = new URL('http://localhost:8080' + msgUrlWithBefore)
  assert.strictEqual(urlObj1.searchParams.get('limit'), '20')
  assert.strictEqual(urlObj1.searchParams.get('before'), '2026-11-15T14:00:00.000Z')
  assert.strictEqual(urlObj1.searchParams.has('before_id'), false, 'timestamp-only call must not send before_id')

  // 3. Remediation Test: Compound cursor with snake_case before_id
  requestedUrls = []
  await service.getMessages('test-conv-1', {
    limit: 50,
    before: '2026-11-15T14:00:00.000Z',
    before_id: '11111111-2222-3333-4444-555555555555',
  })
  const msgUrlCompound1 = requestedUrls.find((u) => u.startsWith('/conversations/test-conv-1/messages'))
  assert.ok(msgUrlCompound1)
  const urlObj2 = new URL('http://localhost:8080' + msgUrlCompound1)
  assert.strictEqual(urlObj2.searchParams.get('limit'), '50')
  assert.strictEqual(urlObj2.searchParams.get('before'), '2026-11-15T14:00:00.000Z')
  assert.strictEqual(
    urlObj2.searchParams.get('before_id'),
    '11111111-2222-3333-4444-555555555555',
    'before_id must be sent in query string'
  )

  // 4. Remediation Test: Compound cursor with camelCase beforeId alias
  requestedUrls = []
  await service.getMessages('test-conv-1', {
    limit: 50,
    before: '2026-11-15T14:00:00.000Z',
    beforeId: '99999999-8888-7777-6666-555555555555',
  })
  const msgUrlCompound2 = requestedUrls.find((u) => u.startsWith('/conversations/test-conv-1/messages'))
  assert.ok(msgUrlCompound2)
  const urlObj3 = new URL('http://localhost:8080' + msgUrlCompound2)
  assert.strictEqual(
    urlObj3.searchParams.get('before_id'),
    '99999999-8888-7777-6666-555555555555',
    'beforeId alias must be serialized as before_id query parameter'
  )
})
