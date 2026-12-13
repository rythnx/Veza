/**
 * Real-Time Event Service Contracts & Implementations
 * Connects to Go WebSocket endpoint (ws://localhost:8080/api/v1/ws).
 */

import type { RealtimeEventType } from '../../types/events'
import { apiClient } from '../api/apiClient.ts'

/**
 * Per-event-family payload validation.
 * Rejects frames missing required fields to prevent crashes from malformed server events.
 * This is a defence-in-depth measure; the server is responsible for correct formatting.
 */
function isValidRealtimePayload(type: string, payload: unknown): boolean {
  if (payload === null || typeof payload !== 'object') {
    switch (type) {
      case 'message.created':
      case 'message.updated':
      case 'message.edited':
      case 'message.deleted':
      case 'message.expired':
      case 'message.read':
      case 'reaction.added':
      case 'reaction.removed':
      case 'message.reaction_added':
      case 'message.reaction_removed':
      case 'pinned.updated':
      case 'conversation.pinned_updated':
      case 'settings.updated':
      case 'conversation.settings_updated':
      case 'view_once.consumed':
      case 'message.view_once_consumed':
      case 'conversation.archived':
      case 'conversation.archived_updated':
      case 'presence.updated':
      case 'typing.started':
      case 'typing.stopped':
      case 'group.member_added':
      case 'group.member_removed':
      case 'group.member_left':
      case 'group.member_joined':
      case 'group.role_updated':
      case 'group.updated':
      case 'conversation.deleted':
        return false
      default:
        return true
    }
  }

  const p = payload as Record<string, unknown>

  switch (type) {
    case 'message.created':
    case 'message.updated':
    case 'message.edited':
      // Accept either direct Message object (with id), payload with message_id/messageId, or wrapper { conversationId, message }
      return (
        (p.id !== undefined && (typeof p.id === 'string' || typeof p.id === 'number')) ||
        (p.message_id !== undefined && (typeof p.message_id === 'string' || typeof p.message_id === 'number')) ||
        (p.messageId !== undefined && (typeof p.messageId === 'string' || typeof p.messageId === 'number')) ||
        (p.message !== null && typeof p.message === 'object')
      )

    case 'message.deleted':
      return (
        p.id !== undefined ||
        p.messageId !== undefined ||
        p.message_id !== undefined
      )

    case 'message.expired':
      return (
        p.id !== undefined ||
        p.messageId !== undefined ||
        p.message_id !== undefined ||
        Array.isArray(p.message_ids) ||
        Array.isArray(p.messageIds)
      )

    case 'message.read':
      return (
        p.id !== undefined ||
        p.messageId !== undefined ||
        p.message_id !== undefined
      )

    case 'reaction.added':
    case 'reaction.removed':
    case 'message.reaction_added':
    case 'message.reaction_removed':
      return (
        typeof p.reaction === 'string' &&
        p.reaction.trim().length > 0 &&
        (p.conversation_id !== undefined ||
          p.conversationId !== undefined ||
          p.message_id !== undefined ||
          p.messageId !== undefined)
      )

    case 'pinned.updated':
    case 'conversation.pinned_updated':
      return (
        (typeof p.action === 'string' && (p.action === 'pinned' || p.action === 'unpinned')) &&
        (p.conversation_id !== undefined ||
          p.conversationId !== undefined ||
          p.message_id !== undefined ||
          p.messageId !== undefined)
      )

    case 'view_once.consumed':
    case 'message.view_once_consumed':
      return (
        p.file_id !== undefined ||
        p.fileId !== undefined ||
        p.message_id !== undefined ||
        p.messageId !== undefined
      )

    case 'group.member_added':
      return (
        p.conversation_id !== undefined ||
        p.conversationId !== undefined
      )

    case 'group.member_removed':
    case 'group.member_left':
    case 'group.member_joined':
      return (
        (p.conversation_id !== undefined || p.conversationId !== undefined) &&
        (p.user_id !== undefined || p.userId !== undefined)
      )

    case 'group.role_updated':
      return (
        (p.conversation_id !== undefined || p.conversationId !== undefined) &&
        (p.user_id !== undefined || p.userId !== undefined) &&
        typeof p.role === 'string'
      )

    case 'group.updated':
      return (
        p.conversation_id !== undefined ||
        p.conversationId !== undefined
      )

    case 'conversation.deleted':
      return (
        p.conversation_id !== undefined ||
        p.conversationId !== undefined
      )

    case 'presence.updated':
      return (
        typeof p.userId === 'string' ||
        typeof p.user_id === 'string' ||
        p.presence !== undefined
      )

    case 'typing.started':
    case 'typing.stopped':
      return (
        typeof p.conversationId === 'string' ||
        typeof p.conversation_id === 'string' ||
        typeof p.conversationId === 'number' ||
        typeof p.userId === 'string' ||
        typeof p.user_id === 'string'
      )

    default:
      return true
  }
}

export interface IRealtimeService {
  connect(): void
  disconnect(): void
  subscribe<T>(event: RealtimeEventType, handler: (payload: T) => void): () => void
  on<T>(event: RealtimeEventType, handler: (payload: T) => void): () => void
  emit<T>(event: RealtimeEventType, payload: T): void
}

const EVENT_ALIASES: Record<string, string> = {
  'message.reaction_added': 'reaction.added',
  'reaction.added': 'message.reaction_added',
  'message.reaction_removed': 'reaction.removed',
  'reaction.removed': 'message.reaction_removed',
  'conversation.pinned_updated': 'pinned.updated',
  'pinned.updated': 'conversation.pinned_updated',
  'message.view_once_consumed': 'view_once.consumed',
  'view_once.consumed': 'message.view_once_consumed',
  'conversation.settings_updated': 'settings.updated',
  'settings.updated': 'conversation.settings_updated',
  'conversation.archived_updated': 'conversation.archived',
  'conversation.archived': 'conversation.archived_updated',
}

export class MockRealtimeService implements IRealtimeService {
  private listeners: Map<RealtimeEventType, Set<(payload: unknown) => void>> = new Map()

  public connect(): void {
    // No-op for mock preview
  }

  public disconnect(): void {
    this.listeners.clear()
  }

  public subscribe<T>(event: RealtimeEventType, handler: (payload: T) => void): () => void {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, new Set())
    }
    const fn = handler as (payload: unknown) => void
    this.listeners.get(event)!.add(fn)

    return () => {
      this.listeners.get(event)?.delete(fn)
    }
  }

  public on<T>(event: RealtimeEventType, handler: (payload: T) => void): () => void {
    return this.subscribe(event, handler)
  }

  public emit<T>(event: RealtimeEventType, payload: T): void {
    const handlers = this.listeners.get(event)
    if (handlers) {
      handlers.forEach((h) => h(payload))
    }
    const alias = EVENT_ALIASES[event]
    if (alias) {
      const aliasHandlers = this.listeners.get(alias as RealtimeEventType)
      if (aliasHandlers) {
        aliasHandlers.forEach((h) => h(payload))
      }
    }
  }
}

export class WebSocketRealtimeService implements IRealtimeService {
  private ws: WebSocket | null = null
  private listeners: Map<RealtimeEventType, Set<(payload: unknown) => void>> = new Map()
  private wsUrl: string
  private ticketClient: { post: <T>(path: string, body?: unknown, opts?: { signal?: AbortSignal }) => Promise<T> }
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private backoffMs = 1000
  private readonly maxBackoffMs = 15000
  private isExplicitDisconnect = false
  private connectionGeneration = 0
  private ticketAbortController: AbortController | null = null

  constructor(
    wsUrl?: string,
    ticketClient: { post: <T>(path: string, body?: unknown, opts?: { signal?: AbortSignal }) => Promise<T> } = apiClient
  ) {
    this.ticketClient = ticketClient
    const envWsUrl =
      typeof import.meta !== 'undefined' && import.meta.env
        ? (import.meta.env.VITE_WS_URL as string | undefined)
        : undefined
    const isDev =
      typeof import.meta !== 'undefined' && import.meta.env
        ? Boolean(import.meta.env.DEV)
        : false
    const hasWindow = typeof window !== 'undefined' && Boolean(window.location?.host)
    const isViteDevPort = hasWindow && window.location.port === '5173'
    const isLocalEnvWs = Boolean(
      envWsUrl && (envWsUrl.includes('localhost') || envWsUrl.includes('127.0.0.1'))
    )

    if (wsUrl) {
      this.wsUrl = wsUrl
    } else if (hasWindow) {
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
      if (envWsUrl && !isLocalEnvWs) {
        this.wsUrl = envWsUrl
      } else if (isDev && isViteDevPort) {
        this.wsUrl = `${protocol}//${window.location.hostname}:8080/api/v1/ws`
      } else {
        // Derive WebSocket URL from current page origin so CSP `connect-src 'self'`
        // permits both localhost and 127.0.0.1 across any backend port.
        this.wsUrl = `${protocol}//${window.location.host}/api/v1/ws`
      }
    } else if (envWsUrl) {
      this.wsUrl = envWsUrl
    } else if (isDev) {
      this.wsUrl = 'ws://localhost:8080/api/v1/ws'
    } else {
      this.wsUrl = '/api/v1/ws'
    }
  }

  public isConnected(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN
  }

  public async connect(): Promise<void> {
    this.isExplicitDisconnect = false
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return
    }

    const currentGeneration = ++this.connectionGeneration
    if (this.ticketAbortController) {
      this.ticketAbortController.abort()
      this.ticketAbortController = null
    }

    try {
      let url = this.wsUrl
      if (typeof window !== 'undefined') {
        const abortCtrl = new AbortController()
        this.ticketAbortController = abortCtrl

        try {
          // Obtain short-lived single-use ticket via cookie-authenticated POST; never pass session token in query string
          const res = await this.ticketClient.post<{ ticket: string }>('/ws/ticket', {}, {
            signal: abortCtrl.signal,
          })

          if (this.isExplicitDisconnect || this.connectionGeneration !== currentGeneration) {
            return
          }

          if (res && res.ticket) {
            url += (url.includes('?') ? '&' : '?') + `ticket=${encodeURIComponent(res.ticket)}`
          } else {
            return
          }
        } catch (e: unknown) {
          if (this.isExplicitDisconnect || this.connectionGeneration !== currentGeneration) {
            return
          }
          // If unauthenticated (401), stop immediately without looping reconnects
          const status = (e as { status?: number })?.status
          if (status === 401) {
            return
          }
          console.warn('Failed to obtain WebSocket ticket:', e)
          this.scheduleReconnect()
          return
        } finally {
          if (this.ticketAbortController === abortCtrl) {
            this.ticketAbortController = null
          }
        }
      }

      if (this.isExplicitDisconnect || this.connectionGeneration !== currentGeneration) {
        return
      }

      const socket = new WebSocket(url)
      this.ws = socket

      socket.onopen = () => {
        if (this.isExplicitDisconnect || this.connectionGeneration !== currentGeneration) {
          socket.close()
          return
        }
        this.backoffMs = 1000
        if (this.reconnectTimer) {
          clearTimeout(this.reconnectTimer)
          this.reconnectTimer = null
        }
      }

      socket.onmessage = (event) => {
        if (this.connectionGeneration !== currentGeneration) {
          return
        }
        try {
          const parsed = JSON.parse(event.data)
          if (parsed && typeof parsed === 'object' && typeof parsed.type === 'string') {
            if (!isValidRealtimePayload(parsed.type, parsed.payload)) {
              return
            }
            const handlers = this.listeners.get(parsed.type as RealtimeEventType)
            if (handlers) {
              handlers.forEach((h) => h(parsed.payload))
            }
            const alias = EVENT_ALIASES[parsed.type]
            if (alias) {
              const aliasHandlers = this.listeners.get(alias as RealtimeEventType)
              if (aliasHandlers) {
                aliasHandlers.forEach((h) => h(parsed.payload))
              }
            }
          }
        } catch {
          // Non-JSON frame
        }
      }

      socket.onclose = (event) => {
        if (this.ws === socket) {
          this.ws = null
        }
        if (event.code === 4401) {
          this.isExplicitDisconnect = true
          if (this.reconnectTimer) {
            clearTimeout(this.reconnectTimer)
            this.reconnectTimer = null
          }
          if (typeof window !== 'undefined') {
            window.dispatchEvent(
              new CustomEvent('veza:unauthorized', {
                detail: { source: 'websocket', code: event.code, reason: event.reason || 'session_revoked' },
              })
            )
          }
          return
        }
        if (this.connectionGeneration === currentGeneration && !this.isExplicitDisconnect) {
          this.scheduleReconnect()
        }
      }

      socket.onerror = () => {
        if (this.ws === socket) {
          try {
            socket.close()
          } catch {
            // ignore
          }
        }
      }
    } catch {
      if (this.connectionGeneration === currentGeneration && !this.isExplicitDisconnect) {
        this.scheduleReconnect()
      }
    }
  }

  private scheduleReconnect(): void {
    if (this.isExplicitDisconnect || this.reconnectTimer) return
    // Bounded exponential backoff with randomized jitter (+/- 25%) to prevent thundering herd
    const jitter = 0.75 + Math.random() * 0.5
    const delay = Math.round(this.backoffMs * jitter)
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      this.backoffMs = Math.min(this.backoffMs * 1.5, this.maxBackoffMs)
      this.connect()
    }, delay)
  }

  public disconnect(): void {
    this.isExplicitDisconnect = true
    this.connectionGeneration++

    if (this.ticketAbortController) {
      this.ticketAbortController.abort()
      this.ticketAbortController = null
    }
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
    if (this.ws) {
      try {
        this.ws.close()
      } catch {
        // ignore
      }
      this.ws = null
    }
  }

  public subscribe<T>(event: RealtimeEventType, handler: (payload: T) => void): () => void {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, new Set())
    }
    const fn = handler as (payload: unknown) => void
    this.listeners.get(event)!.add(fn)

    return () => {
      this.listeners.get(event)?.delete(fn)
    }
  }

  public on<T>(event: RealtimeEventType, handler: (payload: T) => void): () => void {
    return this.subscribe(event, handler)
  }

  public emit<T>(event: RealtimeEventType, payload: T): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type: event, payload }))
    }
  }
}
