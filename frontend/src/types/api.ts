/**
 * Standard API Envelope and Error Contracts
 * Matching canonical REST patterns for future Go API integration.
 */

export interface ApiResponse<T> {
  data: T
  status: number
  message?: string
  meta?: {
    page?: number
    limit?: number
    total?: number
  }
}

export interface ApiErrorPayload {
  code: string
  message: string
  details?: Record<string, string[]>
}

export class VezaApiError extends Error {
  public readonly code: string
  public readonly status: number
  public readonly details?: Record<string, string[]>

  constructor(status: number, payload: ApiErrorPayload) {
    super(payload.message || 'API request failed')
    this.name = 'VezaApiError'
    this.status = status
    this.code = payload.code || 'UNKNOWN_ERROR'
    this.details = payload.details
  }
}
