import { test } from 'node:test'
import assert from 'node:assert/strict'
import { WebSocketRealtimeService } from '../src/services/events/realtimeService.ts'

// Polyfill window / location for Node environment
if (typeof globalThis.window === 'undefined') {
  globalThis.window = {
    location: {
      hostname: 'localhost',
      protocol: 'http:',
      host: 'localhost:8080',
      origin: 'http://localhost:8080',
    },
    localStorage: {
      getItem: () => null,
      setItem: () => {},
      removeItem: () => {},
    },
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit 2: WebSocket Event Schema Validation
// ─────────────────────────────────────────────────────────────────────────────

test('Audit 2: Per-event schema validation rejects malformed payloads and passes valid ones', async () => {
  let clientMessageHandler
  const originalWS = globalThis.WebSocket
  class MockWS {
    static OPEN = 1
    readyState = MockWS.OPEN
    set onmessage(fn) {
      clientMessageHandler = fn
    }
    close() {}
  }
  globalThis.WebSocket = MockWS

  const originalFetch = globalThis.fetch
  globalThis.fetch = () =>
    Promise.resolve({
      ok: true,
      status: 200,
      json: async () => ({ ticket: 'mock-ticket-audit-2' }),
    })

  try {
    const service = new WebSocketRealtimeService('ws://localhost:8080/api/v1/ws')

    const eventsReceived = {
      messageCreated: 0,
      messageDeleted: 0,
      messageRead: 0,
      presenceUpdated: 0,
      typingStarted: 0,
    }

    service.subscribe('message.created', () => { eventsReceived.messageCreated++ })
    service.subscribe('message.deleted', () => { eventsReceived.messageDeleted++ })
    service.subscribe('message.read', () => { eventsReceived.messageRead++ })
    service.subscribe('presence.updated', () => { eventsReceived.presenceUpdated++ })
    service.subscribe('typing.started', () => { eventsReceived.typingStarted++ })

    await service.connect()
    assert.ok(clientMessageHandler, 'WebSocket onmessage must be registered')

    // ── Negative tests: Malformed payloads should NOT trigger handlers ────────

    // 1. null payload for message.created
    clientMessageHandler({ data: JSON.stringify({ type: 'message.created', payload: null }) })
    assert.strictEqual(eventsReceived.messageCreated, 0, 'null payload should be rejected')

    // 2. primitive payload for message.created
    clientMessageHandler({ data: JSON.stringify({ type: 'message.created', payload: 'just a string' }) })
    assert.strictEqual(eventsReceived.messageCreated, 0, 'primitive payload should be rejected')

    // 3. empty object missing ID for message.created
    clientMessageHandler({ data: JSON.stringify({ type: 'message.created', payload: { text: 'no id' } }) })
    assert.strictEqual(eventsReceived.messageCreated, 0, 'missing id should be rejected')

    // 4. null payload for message.deleted
    clientMessageHandler({ data: JSON.stringify({ type: 'message.deleted', payload: null }) })
    assert.strictEqual(eventsReceived.messageDeleted, 0)

    // 5. empty object for message.deleted
    clientMessageHandler({ data: JSON.stringify({ type: 'message.deleted', payload: {} }) })
    assert.strictEqual(eventsReceived.messageDeleted, 0)

    // 6. null payload for presence.updated
    clientMessageHandler({ data: JSON.stringify({ type: 'presence.updated', payload: null }) })
    assert.strictEqual(eventsReceived.presenceUpdated, 0)

    // 7. presence.updated missing user id
    clientMessageHandler({ data: JSON.stringify({ type: 'presence.updated', payload: { foo: 'bar' } }) })
    assert.strictEqual(eventsReceived.presenceUpdated, 0)

    // 8. null payload for typing.started
    clientMessageHandler({ data: JSON.stringify({ type: 'typing.started', payload: null }) })
    assert.strictEqual(eventsReceived.typingStarted, 0)

    // ── Positive tests: Well-formed payloads MUST trigger handlers ─────────────

    // Valid message.created
    clientMessageHandler({
      data: JSON.stringify({
        type: 'message.created',
        payload: { id: 'msg-valid-1', text: 'hello' },
      }),
    })
    assert.strictEqual(eventsReceived.messageCreated, 1, 'valid message.created must be accepted')

    // Valid message.deleted
    clientMessageHandler({
      data: JSON.stringify({
        type: 'message.deleted',
        payload: { messageId: 'msg-valid-1' },
      }),
    })
    assert.strictEqual(eventsReceived.messageDeleted, 1, 'valid message.deleted must be accepted')

    // Valid message.read
    clientMessageHandler({
      data: JSON.stringify({
        type: 'message.read',
        payload: { messageId: 'msg-valid-1', readAt: new Date().toISOString() },
      }),
    })
    assert.strictEqual(eventsReceived.messageRead, 1, 'valid message.read must be accepted')

    // Valid presence.updated
    clientMessageHandler({
      data: JSON.stringify({
        type: 'presence.updated',
        payload: { userId: 'user-123', presence: 'online' },
      }),
    })
    assert.strictEqual(eventsReceived.presenceUpdated, 1, 'valid presence.updated must be accepted')

    // Valid typing.started
    clientMessageHandler({
      data: JSON.stringify({
        type: 'typing.started',
        payload: { conversationId: 'conv-123', userId: 'user-123' },
      }),
    })
    assert.strictEqual(eventsReceived.typingStarted, 1, 'valid typing.started must be accepted')

  } finally {
    globalThis.WebSocket = originalWS
    globalThis.fetch = originalFetch
  }
})

// ─────────────────────────────────────────────────────────────────────────────
// Audit 6: WebSocket Lifecycle Robustness
// ─────────────────────────────────────────────────────────────────────────────

test('Audit 6.1: Repeated connect() calls while OPEN are idempotent and create exactly one socket', async () => {
  let socketCount = 0
  const originalWS = globalThis.WebSocket
  class MockWS {
    static OPEN = 1
    readyState = MockWS.OPEN
    constructor() {
      socketCount++
    }
    close() {
      this.readyState = 3
    }
  }
  globalThis.WebSocket = MockWS

  const originalFetch = globalThis.fetch
  globalThis.fetch = () =>
    Promise.resolve({
      ok: true,
      status: 200,
      json: async () => ({ ticket: 'mock-ticket' }),
    })

  try {
    const service = new WebSocketRealtimeService('ws://localhost:8080/api/v1/ws')
    await service.connect()
    assert.strictEqual(socketCount, 1, 'First connect should create 1 socket')

    // Subsequent connects while OPEN must be no-ops
    await service.connect()
    await service.connect()
    assert.strictEqual(socketCount, 1, 'Subsequent connect() while OPEN must not create additional sockets')
  } finally {
    globalThis.WebSocket = originalWS
    globalThis.fetch = originalFetch
  }
})

test('Audit 6.2: Stale ticket arrival after newer connect() does not clobber new connection', async () => {
  let createdSockets = []
  const originalWS = globalThis.WebSocket
  class MockWS {
    static OPEN = 1
    static CONNECTING = 0
    readyState = MockWS.OPEN
    constructor(url) {
      this.url = url
      createdSockets.push(this)
    }
    close() {
      this.readyState = 3
    }
  }
  globalThis.WebSocket = MockWS

  let resolveFirstTicket
  const firstTicketPromise = new Promise((r) => { resolveFirstTicket = r })

  const originalFetch = globalThis.fetch
  let fetchCallCount = 0
  globalThis.fetch = () => {
    fetchCallCount++
    if (fetchCallCount === 1) {
      // First ticket is delayed
      return firstTicketPromise.then(() => ({
        ok: true,
        status: 200,
        json: async () => ({ ticket: 'ticket-generation-1' }),
      }))
    }
    // Second ticket resolves immediately
    return Promise.resolve({
      ok: true,
      status: 200,
      json: async () => ({ ticket: 'ticket-generation-2' }),
    })
  }

  try {
    const service = new WebSocketRealtimeService('ws://localhost:8080/api/v1/ws')

    // 1. First connect starts (generation 1, ticket in flight)
    const p1 = service.connect()

    // 2. Disconnect and start second connect (generation 2)
    service.disconnect()
    const p2 = service.connect()
    await p2

    // At this point, generation 2 socket should be created
    assert.strictEqual(createdSockets.length, 1)
    assert.ok(createdSockets[0].url.includes('ticket-generation-2'))

    // 3. Stale first ticket resolves now
    resolveFirstTicket()
    await p1

    // Verify stale ticket did NOT create another socket
    assert.strictEqual(createdSockets.length, 1, 'Stale ticket from generation 1 must not create a socket')
  } finally {
    globalThis.WebSocket = originalWS
    globalThis.fetch = originalFetch
  }
})

test('Audit 6.3: Stale socket events from previous generation are ignored after reconnect', async () => {
  let socketInstances = []
  const originalWS = globalThis.WebSocket
  class MockWS {
    static OPEN = 1
    readyState = MockWS.OPEN
    constructor(url) {
      this.url = url
      socketInstances.push(this)
    }
    close() {
      this.readyState = 3
    }
  }
  globalThis.WebSocket = MockWS

  let ticketCount = 0
  const originalFetch = globalThis.fetch
  globalThis.fetch = () => {
    ticketCount++
    return Promise.resolve({
      ok: true,
      status: 200,
      json: async () => ({ ticket: `ticket-${ticketCount}` }),
    })
  }

  try {
    const service = new WebSocketRealtimeService('ws://localhost:8080/api/v1/ws')
    let messagesReceived = []
    service.subscribe('message.created', (p) => {
      messagesReceived.push(p)
    })

    // Connect generation 1
    await service.connect()
    const socketGen1 = socketInstances[0]
    assert.ok(socketGen1)

    // Disconnect and reconnect to generation 2
    service.disconnect()
    await service.connect()
    const socketGen2 = socketInstances[1]
    assert.ok(socketGen2)

    // Stale message arriving on socketGen1 (generation 1) must be ignored
    socketGen1.onmessage({
      data: JSON.stringify({
        type: 'message.created',
        payload: { id: 'stale-msg', text: 'stale from gen 1' },
      }),
    })
    assert.strictEqual(messagesReceived.length, 0, 'Message from stale socket must NOT be dispatched')

    // Message on socketGen2 (current generation) must be received
    socketGen2.onmessage({
      data: JSON.stringify({
        type: 'message.created',
        payload: { id: 'fresh-msg', text: 'fresh from gen 2' },
      }),
    })
    assert.strictEqual(messagesReceived.length, 1)
    assert.strictEqual(messagesReceived[0].id, 'fresh-msg')
  } finally {
    globalThis.WebSocket = originalWS
    globalThis.fetch = originalFetch
  }
})
