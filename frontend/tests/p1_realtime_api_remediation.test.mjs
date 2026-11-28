import { test } from 'node:test'
import assert from 'node:assert/strict'
import { ApiClient } from '../src/services/api/apiClient.ts'
import { WebSocketRealtimeService } from '../src/services/events/realtimeService.ts'
import { VezaApiError } from '../src/types/api.ts'

// Polyfill window / location for Node environment test runner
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

test('P1.6: ApiClient respects pre-aborted caller AbortSignal', async () => {
  const client = new ApiClient('http://localhost:8080/api/v1')
  const controller = new AbortController()
  controller.abort() // Pre-aborted

  await assert.rejects(
    async () => {
      await client.request('/test-endpoint', { signal: controller.signal })
    },
    (err) => {
      assert.ok(err instanceof VezaApiError, 'Error should be VezaApiError')
      assert.strictEqual(err.code, 'REQUEST_ABORTED')
      return true
    }
  )
})

test('P1.6: ApiClient distinguishes caller abort from timeout', async () => {
  const client = new ApiClient('http://localhost:8080/api/v1')
  const controller = new AbortController()

  // Mock global fetch with delayed response
  const originalFetch = globalThis.fetch
  globalThis.fetch = (_url, options) => {
    return new Promise((resolve, reject) => {
      const signal = options?.signal
      if (signal) {
        signal.addEventListener('abort', () => {
          const abortErr = new Error('The operation was aborted')
          abortErr.name = 'AbortError'
          reject(abortErr)
        })
      }
    })
  }

  try {
    const promise = client.request('/test-delayed', {
      signal: controller.signal,
      timeoutMs: 5000,
    })

    // Abort after 50ms (well before 5s timeout)
    setTimeout(() => controller.abort(), 50)

    await assert.rejects(
      promise,
      (err) => {
        assert.ok(err instanceof VezaApiError)
        assert.strictEqual(err.code, 'REQUEST_ABORTED')
        assert.strictEqual(err.status, 0)
        return true
      }
    )
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('P1.6: ApiClient converts genuine timeout to 408 TIMEOUT', async () => {
  const client = new ApiClient('http://localhost:8080/api/v1')

  const originalFetch = globalThis.fetch
  globalThis.fetch = (_url, options) => {
    return new Promise((resolve, reject) => {
      const signal = options?.signal
      if (signal) {
        signal.addEventListener('abort', () => {
          const abortErr = new Error('The operation was aborted')
          abortErr.name = 'AbortError'
          reject(abortErr)
        })
      }
    })
  }

  try {
    // 50ms timeout without caller abort
    await assert.rejects(
      async () => {
        await client.request('/test-timeout', { timeoutMs: 50 })
      },
      (err) => {
        assert.ok(err instanceof VezaApiError)
        assert.strictEqual(err.code, 'TIMEOUT')
        assert.strictEqual(err.status, 408)
        return true
      }
    )
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('P1.5: WebSocket ticket resolution race: disconnect() before ticket arrival never connects', async () => {
  let webSocketConstructed = false

  // Mock global WebSocket
  const originalWS = globalThis.WebSocket
  class MockWS {
    static OPEN = 1
    static CONNECTING = 0
    static CLOSING = 2
    static CLOSED = 3

    readyState = MockWS.CONNECTING
    constructor(_url) {
      webSocketConstructed = true
    }
    close() {
      this.readyState = MockWS.CLOSED
    }
  }
  globalThis.WebSocket = MockWS

  // Mock apiClient.post to delay ticket resolution
  let resolveTicket
  const ticketPromise = new Promise((resolve) => {
    resolveTicket = resolve
  })

  const originalFetch = globalThis.fetch
  globalThis.fetch = (url) => {
    if (String(url).includes('/ws/ticket')) {
      return ticketPromise.then(() => ({
        ok: true,
        status: 200,
        json: async () => ({ ticket: 'mock-valid-ticket-123' }),
      }))
    }
    return Promise.reject(new Error('unhandled mock url'))
  }

  try {
    const service = new WebSocketRealtimeService('ws://localhost:8080/api/v1/ws')

    // 1. Start connecting (ticket request is now in-flight)
    const connectPromise = service.connect()

    // 2. User logs out or calls disconnect() before ticket response arrives
    service.disconnect()

    // 3. Ticket response now resolves
    resolveTicket()
    await connectPromise

    // 4. Verify WebSocket was NEVER created because generation counter / isExplicitDisconnect cancelled it
    assert.strictEqual(webSocketConstructed, false, 'WebSocket must NOT be created after disconnect() was called during ticket fetch')
    assert.strictEqual(service.isConnected(), false)
  } finally {
    globalThis.WebSocket = originalWS
    globalThis.fetch = originalFetch
  }
})

test('2E.A: WebSocket runtime validation handles malformed payloads gracefully', async () => {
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
  globalThis.fetch = (url) => {
    if (String(url).includes('/ws/ticket')) {
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({ ticket: 'mock-ticket' }),
      })
    }
    return Promise.reject(new Error('unhandled'))
  }

  try {
    const service = new WebSocketRealtimeService('ws://localhost:8080/api/v1/ws')
    let receivedPayload = null
    service.subscribe('message.created', (payload) => {
      receivedPayload = payload
    })

    await service.connect()
    assert.ok(clientMessageHandler, 'onmessage handler should be registered')

    // 1. Send malformed non-JSON frame (should not throw)
    assert.doesNotThrow(() => {
      clientMessageHandler({ data: 'not-json-at-all{{' })
    })
    assert.strictEqual(receivedPayload, null)

    // 2. Send JSON missing type or null (should not throw)
    assert.doesNotThrow(() => {
      clientMessageHandler({ data: JSON.stringify({ notType: 'foo' }) })
    })
    assert.strictEqual(receivedPayload, null)

    assert.doesNotThrow(() => {
      clientMessageHandler({ data: JSON.stringify(null) })
    })
    assert.strictEqual(receivedPayload, null)

    assert.doesNotThrow(() => {
      clientMessageHandler({ data: JSON.stringify(42) })
    })
    assert.strictEqual(receivedPayload, null)

    // 3. Send valid payload
    clientMessageHandler({
      data: JSON.stringify({
        type: 'message.created',
        payload: { id: 'msg-123', text: 'hello' },
      }),
    })
    assert.deepStrictEqual(receivedPayload, { id: 'msg-123', text: 'hello' })
  } finally {
    globalThis.WebSocket = originalWS
    globalThis.fetch = originalFetch
  }
})

test('CSP connect-src self alignment: WebSocketRealtimeService uses window.location.host', async () => {
  const prevLoc = globalThis.window.location
  const originalWS = globalThis.WebSocket
  const originalFetch = globalThis.fetch
  const dialedUrls = []

  class CaptureWS {
    static OPEN = 1
    static CONNECTING = 0
    readyState = CaptureWS.OPEN
    constructor(url) {
      dialedUrls.push(url)
    }
    close() {}
  }

  globalThis.WebSocket = CaptureWS
  globalThis.fetch = (url) => {
    if (String(url).includes('/ws/ticket')) {
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({ ticket: 'csp-ticket' }),
      })
    }
    return Promise.reject(new Error('unhandled'))
  }

  try {
    globalThis.window.location = {
      hostname: '127.0.0.1',
      protocol: 'http:',
      host: '127.0.0.1:8081',
      port: '8081',
      origin: 'http://127.0.0.1:8081',
    }
    const localService = new WebSocketRealtimeService()
    await localService.connect()
    assert.strictEqual(dialedUrls[0], 'ws://127.0.0.1:8081/api/v1/ws?ticket=csp-ticket')

    globalThis.window.location = {
      hostname: 'chat.veza.example',
      protocol: 'https:',
      host: 'chat.veza.example',
      port: '',
      origin: 'https://chat.veza.example',
    }
    const prodService = new WebSocketRealtimeService()
    await prodService.connect()
    assert.strictEqual(dialedUrls[1], 'wss://chat.veza.example/api/v1/ws?ticket=csp-ticket')
  } finally {
    globalThis.window.location = prevLoc
    globalThis.WebSocket = originalWS
    globalThis.fetch = originalFetch
  }
})
