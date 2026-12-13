/**
 * VEZA Centralized API Client
 *
 * Production-ready HTTP client abstraction.
 * Ready for Go backend integration (REST endpoints).
 */

import { VezaApiError } from '../../types/api.ts'

export interface RequestOptions extends RequestInit {
  params?: Record<string, string | number | boolean | undefined>
  timeoutMs?: number
}

export interface UploadProgressEvent {
  loaded: number
  total: number
  percentage: number
  speedBytesPerSec: number
  estimatedRemainingSec: number | null
}

export class ApiClient {
  private baseUrl: string
  private token: string | null = null
  private currentUserId: string | null = null
  private sessionGeneration = 0
  private inFlightRequests = new Map<string, Promise<unknown>>()

  constructor(baseUrl?: string) {
    const metaEnv = typeof import.meta !== 'undefined' && 'env' in import.meta ? (import.meta as { env?: Record<string, string | boolean> }).env : undefined
    const isLocalhostHost = typeof window === 'undefined' || !window.location.hostname ||
      window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1'

    if (baseUrl) {
      this.baseUrl = baseUrl
    } else if (
      metaEnv?.VITE_API_BASE_URL &&
      (isLocalhostHost || !String(metaEnv.VITE_API_BASE_URL).includes('localhost'))
    ) {
      this.baseUrl = metaEnv.VITE_API_BASE_URL as string
    } else if (metaEnv?.DEV && isLocalhostHost) {
      this.baseUrl = 'http://localhost:8080/api/v1'
    } else {
      this.baseUrl = '/api/v1'
    }
  }

  public setCurrentUser(userId: string | null) {
    if (this.currentUserId !== userId) {
      this.currentUserId = userId
      this.sessionGeneration++
      this.clearInFlightRequests()
    }
  }

  public clearInFlightRequests() {
    this.inFlightRequests.clear()
  }

  public setToken(token: string | null) {
    if (this.token !== token) {
      this.token = token
      this.sessionGeneration++
      this.clearInFlightRequests()
    }
    // Under HttpOnly cookie session architecture, session tokens must never be written to localStorage.
    // If explicitly clearing the token (e.g. on logout/expiry), ensure any lingering legacy token is removed.
    if (!token && typeof window !== 'undefined' && window.localStorage) {
      localStorage.removeItem('veza_token')
    }
  }

  public getToken(): string | null {
    return this.token
  }

  public buildUrl(endpoint: string, params?: Record<string, string | number | boolean | undefined>): string {
    if (endpoint.startsWith('http://') || endpoint.startsWith('https://')) {
      const url = new URL(endpoint)
      if (params) {
        Object.entries(params).forEach(([key, value]) => {
          if (value !== undefined) {
            url.searchParams.append(key, String(value))
          }
        })
      }
      return url.toString()
    }

    let cleanEndpoint = endpoint.startsWith('/') ? endpoint : `/${endpoint}`
    // Prevent double-prefixing /api/v1 if endpoint already includes baseUrl
    if (this.baseUrl && cleanEndpoint.startsWith(this.baseUrl)) {
      cleanEndpoint = cleanEndpoint.substring(this.baseUrl.length)
      if (!cleanEndpoint.startsWith('/')) {
        cleanEndpoint = `/${cleanEndpoint}`
      }
    }
    if (cleanEndpoint.startsWith('/api/v1/')) {
      cleanEndpoint = cleanEndpoint.substring('/api/v1'.length)
    }

    const fullPath = `${this.baseUrl}${cleanEndpoint}`
    const baseOrigin = typeof window !== 'undefined' && window.location ? window.location.origin : 'http://localhost:8080'
    const url = fullPath.startsWith('http://') || fullPath.startsWith('https://')
      ? new URL(fullPath)
      : new URL(fullPath, baseOrigin)

    if (params) {
      Object.entries(params).forEach(([key, value]) => {
        if (value !== undefined) {
          url.searchParams.append(key, String(value))
        }
      })
    }

    return url.toString()
  }

  private handleUnauthorized(endpoint: string): void {
    this.token = null
    if (typeof window !== 'undefined' && window.localStorage) {
      localStorage.removeItem('veza_token')
      localStorage.removeItem('veza_user_id')
    }
    const clean = endpoint.split('?')[0]
    if (
      typeof window !== 'undefined' &&
      typeof window.dispatchEvent === 'function' &&
      typeof CustomEvent === 'function' &&
      clean !== '/auth/login' &&
      clean !== '/auth/register' &&
      clean !== '/auth/verify-email'
    ) {
      window.dispatchEvent(new CustomEvent('veza:unauthorized', { detail: { source: 'http', endpoint: clean } }))
    }
  }

  public async request<T>(endpoint: string, options: RequestOptions = {}): Promise<T> {
    const { params, timeoutMs = 30000, headers: customHeaders, ...fetchOptions } = options
    const url = this.buildUrl(endpoint, params)
    const method = (fetchOptions.method || 'GET').toUpperCase()
    const isGet = method === 'GET'
    const token = this.getToken()
    const cacheKey = isGet ? `${url}::gen_${this.sessionGeneration}::uid_${this.currentUserId || 'anon'}::tok_${token || ''}` : ''

    if (isGet && this.inFlightRequests.has(cacheKey)) {
      const existingPromise = this.inFlightRequests.get(cacheKey) as Promise<T>
      const callerSignal = fetchOptions.signal
      if (!callerSignal) {
        return existingPromise
      }
      if (callerSignal.aborted) {
        return Promise.reject(new VezaApiError(0, { code: 'REQUEST_ABORTED', message: 'Request was aborted by caller' }))
      }
      return new Promise<T>((resolve, reject) => {
        const onAbort = () => {
          callerSignal.removeEventListener('abort', onAbort)
          reject(new VezaApiError(0, { code: 'REQUEST_ABORTED', message: 'Request was aborted by caller' }))
        }
        callerSignal.addEventListener('abort', onAbort)
        existingPromise
          .then((res) => {
            callerSignal.removeEventListener('abort', onAbort)
            resolve(res)
          })
          .catch((err) => {
            callerSignal.removeEventListener('abort', onAbort)
            reject(err)
          })
      })
    }

    const executeFetch = async (): Promise<T> => {
      const headers = new Headers(customHeaders)
      if (!headers.has('Content-Type') && !(fetchOptions.body instanceof FormData)) {
        headers.set('Content-Type', 'application/json')
      }
      if (!headers.has('Accept')) {
        headers.set('Accept', 'application/json')
      }
      // Anti-CSRF custom request headers (browsers block cross-origin custom headers without CORS preflight)
      if (!headers.has('X-Requested-With')) {
        headers.set('X-Requested-With', 'XMLHttpRequest')
      }
      if (!headers.has('X-Veza-Client')) {
        headers.set('X-Veza-Client', 'web')
      }
      if (token && !headers.has('Authorization')) {
        headers.set('Authorization', `Bearer ${token}`)
      }

      const callerSignal = fetchOptions.signal
      if (callerSignal?.aborted) {
        throw new VezaApiError(0, {
          code: 'REQUEST_ABORTED',
          message: 'Request was aborted by caller',
        })
      }

      const controller = new AbortController()
      let timedOut = false
      const timer = setTimeout(() => {
        timedOut = true
        controller.abort()
      }, timeoutMs)

      let abortListener: (() => void) | undefined
      if (callerSignal) {
        abortListener = () => {
          controller.abort()
        }
        callerSignal.addEventListener('abort', abortListener)
      }

      try {
        const response = await fetch(url, {
          ...fetchOptions,
          credentials: 'include',
          headers,
          signal: controller.signal,
        })

        clearTimeout(timer)
        if (callerSignal && abortListener) {
          callerSignal.removeEventListener('abort', abortListener)
        }

        if (!response.ok) {
          if (response.status === 401) {
            this.handleUnauthorized(endpoint)
          }
          let errorPayload = { code: 'HTTP_ERROR', message: `Request failed with status ${response.status}` }
          try {
            const parsed = await response.json()
            if (parsed && typeof parsed === 'object') {
              const msg = (parsed as { error?: string; message?: string }).error || (parsed as { error?: string; message?: string }).message || `Request failed with status ${response.status}`
              errorPayload = { ...parsed, message: msg }
            }
          } catch {
            // Response body was not JSON
          }
          throw new VezaApiError(response.status, errorPayload)
        }

        if (response.status === 204) {
          return {} as T
        }

        return (await response.json()) as T
      } catch (err: unknown) {
        clearTimeout(timer)
        if (callerSignal && abortListener) {
          callerSignal.removeEventListener('abort', abortListener)
        }
        if (err instanceof VezaApiError) throw err

        if (err instanceof Error && err.name === 'AbortError') {
          if (callerSignal?.aborted && !timedOut) {
            throw new VezaApiError(0, {
              code: 'REQUEST_ABORTED',
              message: 'Request was aborted by caller',
            })
          }
          throw new VezaApiError(408, {
            code: 'TIMEOUT',
            message: 'Request timed out after waiting for server response',
          })
        }

        throw new VezaApiError(0, {
          code: 'NETWORK_ERROR',
          message: err instanceof Error ? err.message : 'Network request failed',
        })
      } finally {
        if (isGet) {
          this.inFlightRequests.delete(cacheKey)
        }
      }
    }

    const fetchPromise = executeFetch()
    if (isGet) {
      this.inFlightRequests.set(cacheKey, fetchPromise)
    }

    return fetchPromise
  }

  public get<T>(endpoint: string, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, { ...options, method: 'GET' })
  }

  public post<T>(endpoint: string, body?: unknown, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, {
      ...options,
      method: 'POST',
      body: body instanceof FormData ? body : JSON.stringify(body),
    })
  }

  public put<T>(endpoint: string, body?: unknown, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, {
      ...options,
      method: 'PUT',
      body: body instanceof FormData ? body : JSON.stringify(body),
    })
  }

  public patch<T>(endpoint: string, body?: unknown, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, {
      ...options,
      method: 'PATCH',
      body: body instanceof FormData ? body : JSON.stringify(body),
    })
  }

  public delete<T>(endpoint: string, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, { ...options, method: 'DELETE' })
  }

  /**
   * Upload FormData with real-time progress events using XMLHttpRequest.
   */
  public uploadWithProgress<T>(
    endpoint: string,
    formData: FormData,
    onProgress?: (progress: UploadProgressEvent) => void,
    signal?: AbortSignal
  ): Promise<T> {
    return new Promise((resolve, reject) => {
      const url = this.buildUrl(endpoint)
      const xhr = new XMLHttpRequest()
      xhr.open('POST', url)
      xhr.timeout = 120000
      xhr.withCredentials = true
      xhr.setRequestHeader('X-Requested-With', 'XMLHttpRequest')
      xhr.setRequestHeader('X-Veza-Client', 'web')

      const token = this.getToken()
      if (token) {
        xhr.setRequestHeader('Authorization', `Bearer ${token}`)
      }
      xhr.setRequestHeader('Accept', 'application/json')

      let lastLoaded = 0
      let lastTime = Date.now()
      let speedBytesPerSec = 0
      let totalBytes = 0

      if (onProgress && xhr.upload) {
        xhr.upload.onprogress = (evt) => {
          if (evt.lengthComputable && evt.total > 0) {
            totalBytes = evt.total
            const now = Date.now()
            const timeDelta = (now - lastTime) / 1000
            if (timeDelta >= 0.2 || evt.loaded === evt.total) {
              const bytesDelta = evt.loaded - lastLoaded
              const currentSpeed = timeDelta > 0 ? bytesDelta / timeDelta : 0
              speedBytesPerSec = speedBytesPerSec > 0
                ? Math.round(speedBytesPerSec * 0.65 + currentSpeed * 0.35)
                : Math.round(currentSpeed)
              lastLoaded = evt.loaded
              lastTime = now
            }
            const remainingBytes = Math.max(0, evt.total - evt.loaded)
            const estimatedRemainingSec = speedBytesPerSec > 0
              ? Math.ceil(remainingBytes / speedBytesPerSec)
              : null
            // Never report 100% until backend confirmed response in onload
            const percentage = evt.loaded < evt.total
              ? Math.min(99, Math.round((evt.loaded / evt.total) * 100))
              : 99
            onProgress({
              loaded: evt.loaded,
              total: evt.total,
              percentage,
              speedBytesPerSec,
              estimatedRemainingSec,
            })
          }
        }
      }

      let settled = false
      let onAbort: (() => void) | undefined
      const cleanupSignal = () => {
        if (signal && onAbort) {
          signal.removeEventListener('abort', onAbort)
          onAbort = undefined
        }
      }

      if (signal) {
        if (signal.aborted) {
          xhr.abort()
          reject(new DOMException('Upload aborted by user', 'AbortError'))
          return
        }
        onAbort = () => {
          if (settled) return
          settled = true
          cleanupSignal()
          xhr.abort()
          reject(new DOMException('Upload aborted by user', 'AbortError'))
        }
        signal.addEventListener('abort', onAbort, { once: true })
      }

      xhr.onload = () => {
        cleanupSignal()
        if (settled) return
        settled = true
        if (xhr.status >= 200 && xhr.status < 300) {
          if (onProgress && totalBytes > 0) {
            onProgress({
              loaded: totalBytes,
              total: totalBytes,
              percentage: 100,
              speedBytesPerSec: 0,
              estimatedRemainingSec: 0,
            })
          }
          try {
            const parsed = xhr.responseText ? JSON.parse(xhr.responseText) : {}
            resolve(parsed as T)
          } catch {
            resolve({} as T)
          }
        } else {
          if (xhr.status === 401) {
            this.handleUnauthorized(endpoint)
          }
          let errorPayload = { code: 'HTTP_ERROR', message: `Upload failed with status ${xhr.status}` }
          try {
            const parsed = JSON.parse(xhr.responseText)
            if (parsed && typeof parsed === 'object') {
              const msg = parsed.error || parsed.message || `Upload failed with status ${xhr.status}`
              errorPayload = { ...parsed, message: msg }
            }
          } catch {
            // non-json error
          }
          reject(new VezaApiError(xhr.status, errorPayload))
        }
      }

      xhr.onerror = () => {
        cleanupSignal()
        if (settled) return
        settled = true
        reject(new TypeError('Network request failed during upload'))
      }

      xhr.ontimeout = () => {
        cleanupSignal()
        if (settled) return
        settled = true
        reject(new Error('Upload timed out'))
      }

      xhr.send(formData)
    })
  }
}

export const apiClient = new ApiClient()
