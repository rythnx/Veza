/**
 * VEZA Unified Authoritative IndexedDB Database Module (veza_crypto_v2)
 *
 * Consolidates all cryptographic and identity storage into a single
 * versioned database, eliminating multi-module object store upgrade conflicts.
 *
 * Object Stores:
 *   - 'identities'    : user-scoped device identity keypairs (${userId}:identity)
 *   - 'otpks'         : user-scoped one-time prekey stores (${userId}:otpk_store)
 *   - 'content_keys'  : user-scoped unwrapped message content keys (${userId}:${messageRef})
 *   - 'tofu_pins'     : user-scoped contact identity pins (${userId}:${contactId})
 */

export const CRYPTO_DB_NAME = 'veza_crypto_v2'
export const CRYPTO_DB_VERSION = 1

export const STORE_IDENTITIES = 'identities'
export const STORE_OTPKS = 'otpks'
export const STORE_CONTENT_KEYS = 'content_keys'
export const STORE_TOFU_PINS = 'tofu_pins'

interface MockStoreRequest<T> {
  onsuccess: (() => void) | null
  onerror: (() => void) | null
  result: T
}

let currentDB: IDBDatabase | null = null
let currentFactory: IDBFactory | null = null
const storageIdbMap = new WeakMap<object, IDBFactory>()

function createMockIndexedDB(): IDBFactory {
  const stores = new Map<string, Map<string, unknown>>()
  const getStore = (name: string) => {
    if (!stores.has(name)) stores.set(name, new Map())
    return stores.get(name)!
  }

  return {
    open: () => {
      const db = {
        objectStoreNames: {
          contains: () => true,
        },
        createObjectStore: () => {},
        transaction: (storeNames: string | string[]) => {
          const primaryName = Array.isArray(storeNames) ? storeNames[0]! : storeNames
          const map = getStore(primaryName)
          return {
            objectStore: () => ({
              get: (k: string) => {
                const req: MockStoreRequest<unknown> = { onsuccess: null, onerror: null, result: map.get(k) ?? null }
                queueMicrotask(() => req.onsuccess && req.onsuccess())
                return req
              },
              put: (v: unknown, k: string) => {
                map.set(k, v)
                const req: MockStoreRequest<string> = { onsuccess: null, onerror: null, result: k }
                queueMicrotask(() => req.onsuccess && req.onsuccess())
                return req
              },
              delete: (k: string) => {
                map.delete(k)
                const req: MockStoreRequest<undefined> = { onsuccess: null, onerror: null, result: undefined }
                queueMicrotask(() => req.onsuccess && req.onsuccess())
                return req
              },
              getAllKeys: () => {
                const req: MockStoreRequest<string[]> = { onsuccess: null, onerror: null, result: Array.from(map.keys()) }
                queueMicrotask(() => req.onsuccess && req.onsuccess())
                return req
              },
            }),
          }
        },
      }
      const req: {
        onsuccess: (() => void) | null
        onerror: (() => void) | null
        onupgradeneeded: (() => void) | null
        result: typeof db
      } = {
        onsuccess: null,
        onerror: null,
        onupgradeneeded: null,
        result: db,
      }
      queueMicrotask(() => {
        if (req.onupgradeneeded) req.onupgradeneeded()
        if (req.onsuccess) req.onsuccess()
      })
      return req
    },
    _stores: stores,
  } as unknown as IDBFactory
}

function getIDBFactory(): IDBFactory | null {
  // 1. If explicit window.indexedDB is provided (browser or test mock)
  if (typeof window !== 'undefined') {
    if ('indexedDB' in window) {
      return window.indexedDB // if null, returns null
    }
  }

  // 2. If explicitly forced to null on globalThis (e.g. test forcing IDB unavailable)
  const globalRef = globalThis as unknown as { indexedDB?: IDBFactory | null }
  if (typeof globalThis !== 'undefined' && 'indexedDB' in globalThis && globalRef.indexedDB === null) {
    return null
  }

  // 3. Node test runners ONLY: when legacy test setups mock { localStorage } without indexedDB
  const globalProc = (globalThis as Record<string, unknown>).process as { versions?: { node?: string } } | undefined
  if (globalProc?.versions?.node) {
    const win = (globalThis as Record<string, unknown>).window as { localStorage?: object } | undefined
    if (win?.localStorage && typeof win.localStorage === 'object') {
      if (!storageIdbMap.has(win.localStorage)) {
        storageIdbMap.set(win.localStorage, createMockIndexedDB())
      }
      return storageIdbMap.get(win.localStorage)!
    }
  }

  // 4. If explicit globalThis.indexedDB is provided
  if (typeof globalThis !== 'undefined' && 'indexedDB' in globalThis) {
    return globalRef.indexedDB ?? null
  }

  return null
}

export function openCryptoDB(): Promise<IDBDatabase | null> {
  const factory = getIDBFactory()
  if (!factory) {
    currentDB = null
    currentFactory = null
    return Promise.resolve(null)
  }

  // If the active factory instance changed (e.g. test switched localStorage mock or indexedDB mock),
  // re-open the database for the new factory so stores don't cross-contaminate!
  if (currentDB && currentFactory === factory) {
    return Promise.resolve(currentDB)
  }

  currentFactory = factory
  return new Promise((resolve) => {
    try {
      const req = factory.open(CRYPTO_DB_NAME, CRYPTO_DB_VERSION)

      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains(STORE_IDENTITIES)) {
          db.createObjectStore(STORE_IDENTITIES)
        }
        if (!db.objectStoreNames.contains(STORE_OTPKS)) {
          db.createObjectStore(STORE_OTPKS)
        }
        if (!db.objectStoreNames.contains(STORE_CONTENT_KEYS)) {
          db.createObjectStore(STORE_CONTENT_KEYS)
        }
        if (!db.objectStoreNames.contains(STORE_TOFU_PINS)) {
          db.createObjectStore(STORE_TOFU_PINS)
        }
      }

      req.onsuccess = () => {
        const db = req.result
        db.onversionchange = () => {
          try {
            db.close()
          } catch {
            // ignore
          }
          if (currentDB === db) {
            currentDB = null
            currentFactory = null
          }
        }
        db.onclose = () => {
          if (currentDB === db) {
            currentDB = null
            currentFactory = null
          }
        }
        currentDB = db
        resolve(db)
      }
      req.onerror = () => {
        currentDB = null
        console.warn('Failed to open veza_crypto_v2 IndexedDB:', req.error)
        resolve(null)
      }
      req.onblocked = () => {
        currentDB = null
        console.warn('veza_crypto_v2 IndexedDB upgrade blocked by another open tab')
        resolve(null)
      }
    } catch (err) {
      currentDB = null
      console.warn('IndexedDB open exception:', err)
      resolve(null)
    }
  })
}

export async function idbGet<T>(storeName: string, key: string): Promise<T | null> {
  const db = await openCryptoDB()
  if (!db) return null
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(storeName, 'readonly')
      const store = tx.objectStore(storeName)
      const req = store.get(key)
      req.onsuccess = () => resolve((req.result as T) ?? null)
      req.onerror = () => resolve(null)
    } catch {
      resolve(null)
    }
  })
}

export async function idbSet<T>(storeName: string, key: string, value: T): Promise<boolean> {
  const db = await openCryptoDB()
  if (!db) return false
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(storeName, 'readwrite')
      const store = tx.objectStore(storeName)
      const req = store.put(value, key)
      req.onsuccess = () => resolve(true)
      req.onerror = () => resolve(false)
    } catch {
      resolve(false)
    }
  })
}

export async function idbDelete(storeName: string, key: string): Promise<boolean> {
  const db = await openCryptoDB()
  if (!db) return false
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(storeName, 'readwrite')
      const store = tx.objectStore(storeName)
      const req = store.delete(key)
      req.onsuccess = () => resolve(true)
      req.onerror = () => resolve(false)
    } catch {
      resolve(false)
    }
  })
}

export async function idbGetAllKeys(storeName: string): Promise<string[]> {
  const db = await openCryptoDB()
  if (!db) return []
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(storeName, 'readonly')
      const store = tx.objectStore(storeName)
      const req = store.getAllKeys()
      req.onsuccess = () => resolve((req.result as string[]) ?? [])
      req.onerror = () => resolve([])
    } catch {
      resolve([])
    }
  })
}

// In-memory mutex map for environments where navigator.locks is unavailable
const memoryLocks = new Map<string, Promise<unknown>>()

/**
 * Cross-tab and in-memory lock coordinator.
 * Prevents race conditions during OTPK consumption/generation across tabs and async tasks.
 */
export async function withUserLock<T>(
  userId: string,
  lockName: string,
  callback: () => Promise<T>
): Promise<T> {
  const fullLockName = `veza:${lockName}:${userId || 'anonymous'}`

  if (typeof window !== 'undefined' && window.navigator && 'locks' in window.navigator) {
    return window.navigator.locks.request(fullLockName, async () => {
      return await callback()
    })
  }

  // Fallback to promise-chain mutex for environments without navigator.locks
  const prevLock = memoryLocks.get(fullLockName) || Promise.resolve()
  let release: () => void = () => {}
  const nextLock = new Promise<void>((res) => {
    release = res
  })
  memoryLocks.set(fullLockName, nextLock)

  try {
    await prevLock
    return await callback()
  } finally {
    release()
    if (memoryLocks.get(fullLockName) === nextLock) {
      memoryLocks.delete(fullLockName)
    }
  }
}
