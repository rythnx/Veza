/**
 * VEZA Local Zero-Knowledge Search Service
 *
 * Full-text search over decrypted messages using client-side IndexedDB.
 * Guarantees zero plaintext leaks to the server: indexing, tokenization,
 * filtering, and query matching all execute entirely within the browser.
 *
 * Account Isolation:
 * - Physical partition per authenticated account: database is scoped to `veza_search_index_${userId}`.
 * - Every record explicitly contains an immutable `userId`.
 * - Searches fail-closed to empty results if no authenticated user context is set.
 * - Stale indexing promises are guarded by `sessionGeneration` monotonic counter to prevent cross-account writes.
 * - Explicit `clearUserContext()` closes database connections and isolates active state on logout/switch.
 * - Legacy unpartitioned `veza_search_index` is purged on initialization.
 */

import type { Message } from '../../types/models'

export type SearchMediaType = 'all' | 'photos' | 'videos' | 'audio' | 'documents' | 'links' | 'pinned'

export interface SearchFilterOptions {
  conversationId?: string | number
  senderId?: string
  mediaType?: SearchMediaType
  isPinned?: boolean
  dateFrom?: Date
  dateTo?: Date
}

export interface IndexedMessageRecord {
  id: string
  userId: string
  conversationId: string
  senderId: string
  text: string
  tokens: string[]
  time: string
  timestamp: number
  expiresAt?: string
  expiresAtMs?: number | null
  mine: boolean
  hasAttachment: boolean
  isVoice: boolean
  isViewOnce: boolean
  isPinned: boolean
  mediaType: 'photo' | 'video' | 'audio' | 'document' | 'link' | 'none'
  raw: Message
}

function parseExpiryMs(expiresAt?: string): number | null {
  if (!expiresAt) return null
  const ms = Date.parse(expiresAt)
  return Number.isNaN(ms) ? null : ms
}

function isRecordExpired(
  rec: { expiresAtMs?: number | null; expiresAt?: string; raw?: { expiresAt?: string } },
  nowMs: number
): boolean {
  if (typeof rec.expiresAtMs === 'number' && !Number.isNaN(rec.expiresAtMs)) {
    return rec.expiresAtMs <= nowMs
  }
  const parsed = parseExpiryMs(rec.expiresAt || rec.raw?.expiresAt)
  return parsed !== null && parsed <= nowMs
}

const STORE_NAME = 'messages'
const DB_VERSION = 1

function sanitizeDatabaseName(userId: string): string {
  const sanitized = encodeURIComponent(userId).replace(/%/g, '_')
  return `veza_search_index_${sanitized}`
}

function tokenize(text: string): string[] {
  if (!text) return []
  return text
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s]/gu, ' ')
    .split(/\s+/)
    .filter((t) => t.length > 1)
}

function classifyMediaType(msg: Message): 'photo' | 'video' | 'audio' | 'document' | 'link' | 'none' {
  if (msg.isVoice) return 'audio'
  if (msg.attachmentDetails?.mimeType) {
    const mime = msg.attachmentDetails.mimeType.toLowerCase()
    if (mime.startsWith('image/')) return 'photo'
    if (mime.startsWith('video/')) return 'video'
    if (mime.startsWith('audio/')) return 'audio'
    return 'document'
  }
  if (msg.text && (msg.text.includes('http://') || msg.text.includes('https://'))) {
    return 'link'
  }
  return 'none'
}

export class SearchService {
  private currentUserId: string | null = null
  private sessionGeneration = 0
  private dbPromise: Promise<IDBDatabase> | null = null
  private activeDb: IDBDatabase | null = null

  constructor() {
    // Purge legacy unpartitioned global database to prevent residual cross-account leakage
    if (typeof window !== 'undefined' && window.indexedDB) {
      try {
        window.indexedDB.deleteDatabase('veza_search_index')
      } catch {
        // non-blocking
      }
    }
  }

  /**
   * Sets the authenticated account identity.
   * If switching users, closes existing database connections and increments sessionGeneration.
   */
  public setCurrentUserId(userId: string): void {
    const trimmed = (userId || '').trim()
    if (this.currentUserId === trimmed) return

    this.clearUserContext()
    if (trimmed) {
      this.currentUserId = trimmed
      void this.purgeExpired().catch(() => {})
    }
  }

  /**
   * Clears the active search context, terminates database connections, and increments sessionGeneration.
   * Prevents any in-flight indexing promises from writing into subsequent accounts.
   */
  public clearUserContext(): void {
    this.sessionGeneration++
    if (this.activeDb) {
      try {
        this.activeDb.close()
      } catch {
        // ignore
      }
      this.activeDb = null
    }
    this.dbPromise = null
    this.currentUserId = null
  }

  public getCurrentUserId(): string | null {
    return this.currentUserId
  }

  public getSessionGeneration(): number {
    return this.sessionGeneration
  }

  private getDB(): Promise<IDBDatabase> {
    if (!this.currentUserId) {
      return Promise.reject(new Error('Account isolation violation: No authenticated user context set for search index'))
    }

    if (this.dbPromise) return this.dbPromise

    if (typeof window === 'undefined' || !window.indexedDB) {
      return Promise.reject(new Error('IndexedDB is not available in this environment'))
    }

    const targetUser = this.currentUserId
    const gen = this.sessionGeneration
    const dbName = sanitizeDatabaseName(targetUser)

    this.dbPromise = new Promise((resolve, reject) => {
      const request = window.indexedDB.open(dbName, DB_VERSION)

      request.onupgradeneeded = (event) => {
        const db = (event.target as IDBOpenDBRequest).result
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          const store = db.createObjectStore(STORE_NAME, { keyPath: 'id' })
          store.createIndex('userId', 'userId', { unique: false })
          store.createIndex('conversationId', 'conversationId', { unique: false })
          store.createIndex('senderId', 'senderId', { unique: false })
          store.createIndex('timestamp', 'timestamp', { unique: false })
          store.createIndex('mediaType', 'mediaType', { unique: false })
          store.createIndex('isPinned', 'isPinned', { unique: false })
        }
      }

      request.onsuccess = () => {
        // Guard against race conditions if session was cleared/switched while opening
        if (this.sessionGeneration !== gen || this.currentUserId !== targetUser) {
          try {
            request.result.close()
          } catch {
            // ignore
          }
          reject(new Error('Search context invalidated during database initialization'))
          return
        }
        const db = request.result
        db.onversionchange = () => {
          try {
            db.close()
          } catch {
            // ignore
          }
          if (this.activeDb === db) this.activeDb = null
          this.dbPromise = null
        }
        db.onclose = () => {
          if (this.activeDb === db) this.activeDb = null
          this.dbPromise = null
        }
        this.activeDb = db
        resolve(db)
      }

      request.onerror = () => reject(request.error)
    })

    return this.dbPromise
  }

  public async indexMessage(msg: Message): Promise<void> {
    if (!msg || !msg.id || !this.currentUserId) return
    const gen = this.sessionGeneration
    const expectedUser = this.currentUserId

    const idStr = String(msg.id)
    const convIdStr = String(msg.conversationId || '')
    const senderIdStr = String(msg.senderId || '')
    const expiresAtMs = parseExpiryMs(msg.expiresAt)

    // Never persist or keep already-expired disappearing messages in local search storage
    if (expiresAtMs !== null && expiresAtMs <= Date.now()) {
      await this.removeMessage(idStr)
      return
    }

    // Parse timestamp (prefer full ISO createdAt over short display time)
    let ts = Date.now()
    const rawTime = msg.createdAt || msg.time
    if (rawTime) {
      const parsed = Date.parse(rawTime)
      if (!isNaN(parsed)) ts = parsed
    }

    const record: IndexedMessageRecord = {
      id: idStr,
      userId: expectedUser,
      conversationId: convIdStr,
      senderId: senderIdStr,
      text: msg.text || '',
      tokens: tokenize(msg.text || ''),
      time: msg.time,
      timestamp: ts,
      expiresAt: msg.expiresAt,
      expiresAtMs,
      mine: Boolean(msg.mine),
      hasAttachment: Boolean(msg.attachment),
      isVoice: Boolean(msg.isVoice),
      isViewOnce: Boolean(msg.isViewOnce),
      isPinned: Boolean(msg.isPinned),
      mediaType: classifyMediaType(msg),
      raw: msg,
    }

    try {
      const db = await this.getDB()
      // Guard against stale async indexing operations across logout/account switch
      if (this.sessionGeneration !== gen || this.currentUserId !== expectedUser) {
        return
      }

      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite')
        const store = tx.objectStore(STORE_NAME)
        store.put(record)
        tx.oncomplete = () => resolve()
        tx.onerror = () => reject(tx.error)
      })
    } catch (e) {
      console.warn('Failed to index message for local search:', e)
    }
  }

  public async indexMessages(msgs: Message[]): Promise<void> {
    for (const m of msgs) {
      await this.indexMessage(m)
    }
  }

  public async removeMessage(messageId: string | number): Promise<void> {
    if (!this.currentUserId) return
    const gen = this.sessionGeneration
    const expectedUser = this.currentUserId

    try {
      const db = await this.getDB()
      if (this.sessionGeneration !== gen || this.currentUserId !== expectedUser) {
        return
      }

      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite')
        const store = tx.objectStore(STORE_NAME)
        store.delete(String(messageId))
        tx.oncomplete = () => resolve()
        tx.onerror = () => reject(tx.error)
      })
    } catch {
      // ignore
    }
  }

  public async removeMessages(messageIds: Array<string | number>): Promise<void> {
    if (!this.currentUserId || messageIds.length === 0) return
    const gen = this.sessionGeneration
    const expectedUser = this.currentUserId

    try {
      const db = await this.getDB()
      if (this.sessionGeneration !== gen || this.currentUserId !== expectedUser) {
        return
      }

      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite')
        const store = tx.objectStore(STORE_NAME)
        for (const id of messageIds) {
          store.delete(String(id))
        }
        tx.oncomplete = () => resolve()
        tx.onerror = () => reject(tx.error)
      })
    } catch {
      // ignore
    }
  }

  /**
   * Sweeps IndexedDB and deletes all disappearing messages whose expiresAt timestamp has passed.
   */
  public async purgeExpired(nowMs: number = Date.now()): Promise<number> {
    if (!this.currentUserId) return 0
    const gen = this.sessionGeneration
    const expectedUser = this.currentUserId

    let db: IDBDatabase
    try {
      db = await this.getDB()
      if (this.sessionGeneration !== gen || this.currentUserId !== expectedUser) {
        return 0
      }
    } catch {
      return 0
    }

    return new Promise<number>((resolve) => {
      try {
        const tx = db.transaction(STORE_NAME, 'readwrite')
        const store = tx.objectStore(STORE_NAME)
        const request = store.openCursor()
        let purged = 0

        request.onsuccess = (event) => {
          if (this.sessionGeneration !== gen || this.currentUserId !== expectedUser) {
            resolve(purged)
            return
          }
          const cursor = (event.target as IDBRequest<IDBCursorWithValue>).result
          if (cursor) {
            const rec = cursor.value as IndexedMessageRecord
            if (isRecordExpired(rec, nowMs)) {
              cursor.delete()
              purged++
            }
            cursor.continue()
          }
        }
        tx.oncomplete = () => resolve(purged)
        tx.onerror = () => resolve(purged)
      } catch {
        resolve(0)
      }
    })
  }

  public async search(query: string, filters?: SearchFilterOptions): Promise<Message[]> {
    // Fail-closed if no user context is authenticated
    if (!this.currentUserId) {
      return []
    }

    const gen = this.sessionGeneration
    const expectedUser = this.currentUserId
    const qTokens = tokenize(query)
    const nowMs = Date.now()

    let db: IDBDatabase
    try {
      db = await this.getDB()
      if (this.sessionGeneration !== gen || this.currentUserId !== expectedUser) {
        return []
      }
    } catch {
      return []
    }

    return new Promise<Message[]>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly')
      const store = tx.objectStore(STORE_NAME)
      const request = store.openCursor()
      const results: { record: IndexedMessageRecord; score: number }[] = []
      const staleExpiredIds: string[] = []

      request.onsuccess = (event) => {
        if (this.sessionGeneration !== gen || this.currentUserId !== expectedUser) {
          resolve([])
          return
        }

        const cursor = (event.target as IDBRequest<IDBCursorWithValue>).result
        if (cursor) {
          const rec = cursor.value as IndexedMessageRecord

          // Strict account partition validation
          if (rec.userId !== expectedUser) {
            cursor.continue()
            return
          }

          // Never return expired disappearing messages; queue physical purge
          if (isRecordExpired(rec, nowMs)) {
            staleExpiredIds.push(rec.id)
            cursor.continue()
            return
          }

          // Filter conversation
          if (filters?.conversationId && rec.conversationId !== String(filters.conversationId)) {
            cursor.continue()
            return
          }

          // Filter sender
          if (filters?.senderId && rec.senderId !== filters.senderId) {
            cursor.continue()
            return
          }

          // Filter pinned
          if (filters?.isPinned && !rec.isPinned) {
            cursor.continue()
            return
          }

          // Filter media type
          if (filters?.mediaType && filters.mediaType !== 'all') {
            if (filters.mediaType === 'pinned' && !rec.isPinned) {
              cursor.continue()
              return
            }
            if (filters.mediaType === 'photos' && rec.mediaType !== 'photo') {
              cursor.continue()
              return
            }
            if (filters.mediaType === 'videos' && rec.mediaType !== 'video') {
              cursor.continue()
              return
            }
            if (filters.mediaType === 'audio' && rec.mediaType !== 'audio') {
              cursor.continue()
              return
            }
            if (filters.mediaType === 'documents' && rec.mediaType !== 'document') {
              cursor.continue()
              return
            }
            if (filters.mediaType === 'links' && rec.mediaType !== 'link') {
              cursor.continue()
              return
            }
          }

          // Filter date range
          if (filters?.dateFrom && rec.timestamp < filters.dateFrom.getTime()) {
            cursor.continue()
            return
          }
          if (filters?.dateTo && rec.timestamp > filters.dateTo.getTime()) {
            cursor.continue()
            return
          }

          // Relevance scoring for text query
          let score = 0
          if (qTokens.length === 0) {
            score = 1
          } else {
            const lowerText = rec.text.toLowerCase()
            const fullMatch = lowerText.includes(query.toLowerCase())
            if (fullMatch) score += 10

            for (const qt of qTokens) {
              if (rec.tokens.some((t) => t.includes(qt))) {
                score += 2
              }
            }
          }

          if (score > 0) {
            results.push({ record: rec, score })
          }

          cursor.continue()
        } else {
          // Sort results by score (descending) and timestamp (descending)
          results.sort((a, b) => {
            if (b.score !== a.score) return b.score - a.score
            return b.record.timestamp - a.record.timestamp
          })
          const out = results.map((r) => r.record.raw)
          if (staleExpiredIds.length > 0) {
            this.removeMessages(staleExpiredIds).then(() => resolve(out)).catch(() => resolve(out))
            return
          }
          resolve(out)
        }
      }

      request.onerror = () => reject(request.error)
    })
  }

  /**
   * Safely purges an account's local search database on user request or account wipe.
   */
  public async purgeUserDatabase(userId?: string): Promise<void> {
    const target = userId || this.currentUserId
    if (!target) return

    if (this.currentUserId === target) {
      this.clearUserContext()
    }

    if (typeof window !== 'undefined' && window.indexedDB) {
      try {
        await new Promise<void>((resolve, reject) => {
          const req = window.indexedDB.deleteDatabase(sanitizeDatabaseName(target))
          req.onsuccess = () => resolve()
          req.onerror = () => reject(req.error)
          req.onblocked = () => resolve()
        })
      } catch {
        // ignore
      }
    }
  }
}

export const searchService = new SearchService()
