/**
 * Authentication Service Contracts & Implementations
 *
 * Provides a clean boundary separating UI from auth infrastructure.
 * Aligned with VEZA Go backend (/api/v1/auth/*).
 */

import type { User, SessionItem } from '../../types/models'
import { apiClient, ApiClient } from '../api/apiClient.ts'

export interface SignInCredentials {
  identifier: string // email
  password?: string
}

export interface SignUpData {
  username: string
  displayName: string
  email: string
  password?: string
}

export interface SignUpResult {
  userId: string
  message: string
}

export interface DeleteAccountResult {
  operation_id: string
  status: string
  message: string
}

export interface IAuthService {
  signIn(credentials: SignInCredentials): Promise<User>
  signUp(data: SignUpData): Promise<SignUpResult>
  verifyEmail(userId: string, otp: string): Promise<User>
  resendVerification(email: string): Promise<{ success: boolean; message: string }>
  signOut(): Promise<void>
  deleteAccount(password: string, confirmation: string): Promise<DeleteAccountResult>
  getCurrentUser(): Promise<User | null>
  requestPasswordReset(email: string): Promise<{ success: boolean; message: string }>
  resetPassword(email: string, otp: string, newPassword: string): Promise<{ success: boolean; message: string }>
  getSessions(): Promise<SessionItem[]>
  revokeSession(sessionId: string): Promise<void>
}

/**
 * Mock implementation for local preview
 */
export class MockAuthService implements IAuthService {
  private currentUser: User = {
    id: 'usr-rythnx-01',
    displayName: 'Rythnx',
    username: 'rythnx',
    tagline: 'A quieter place to talk.',
    avatarUrl: '/assets/avatar-rythnx.png',
    presence: { online: true },
    isVerified: true,
  }

  public async signIn(credentials: SignInCredentials): Promise<User> {
    await new Promise((r) => setTimeout(r, 200))
    if (!credentials.identifier.trim()) {
      throw new Error('Please enter your email.')
    }
    return this.currentUser
  }

  public async signUp(data: SignUpData): Promise<SignUpResult> {
    await new Promise((r) => setTimeout(r, 250))
    this.currentUser = {
      id: `user-${Date.now()}`,
      displayName: data.displayName || data.username,
      username: data.username,
      email: data.email,
      tagline: 'New member',
      presence: { online: true },
    }
    return {
      userId: this.currentUser.id,
      message: 'Verification code sent to your email.',
    }
  }

  public async verifyEmail(userId: string, otp: string): Promise<User> {
    await new Promise((r) => setTimeout(r, 200))
    if (otp !== '123456' && otp.length !== 6) {
      throw new Error('Invalid verification code.')
    }
    this.currentUser.id = userId
    return this.currentUser
  }

  public async resendVerification(email: string): Promise<{ success: boolean; message: string }> {
    await new Promise((r) => setTimeout(r, 200))
    void email
    return { success: true, message: 'A new verification code has been sent.' }
  }

  public async signOut(): Promise<void> {
    await new Promise((r) => setTimeout(r, 100))
  }

  public async getCurrentUser(): Promise<User | null> {
    return this.currentUser
  }

  public async requestPasswordReset(email: string): Promise<{ success: boolean; message: string }> {
    await new Promise((r) => setTimeout(r, 200))
    return {
      success: true,
      message: `If ${email} is registered, a 6-digit reset code has been dispatched.`,
    }
  }

  public async resetPassword(email: string, otp: string, _newPassword: string): Promise<{ success: boolean; message: string }> {
    await new Promise((r) => setTimeout(r, 200))
    void email
    void _newPassword
    if (otp.length !== 6) {
      throw new Error('Invalid reset code.')
    }
    return {
      success: true,
      message: 'Password reset successfully. Please sign in.',
    }
  }

  public async getSessions(): Promise<SessionItem[]> {
    return [
      {
        id: 'sess-current',
        current: true,
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 86400000 * 30).toISOString(),
      },
    ]
  }

  public async revokeSession(_sessionId: string): Promise<void> {
    void _sessionId
  }

  public async deleteAccount(password: string, confirmation: string): Promise<DeleteAccountResult> {
    await new Promise((r) => setTimeout(r, 200))
    if (!password) throw new Error('Current password is required.')
    if (confirmation.trim() !== 'DELETE') throw new Error("Type 'DELETE' to confirm.")
    return {
      operation_id: `mock-del-${Date.now()}`,
      status: 'deletion_requested',
      message: 'Account deletion scheduled.',
    }
  }
}

interface BackendUserPayload {
  id: string
  username: string
  email?: string
  display_name?: string
  displayName?: string
  tagline?: string
  birthday?: string
  is_verified?: boolean
  isVerified?: boolean
  avatar_url?: string
  avatarUrl?: string
}

function mapBackendUser(raw: BackendUserPayload): User {
  return {
    id: raw.id,
    username: raw.username,
    displayName: raw.displayName || raw.display_name || raw.username,
    email: raw.email,
    tagline: raw.tagline || '',
    birthday: raw.birthday || '',
    isVerified: raw.isVerified ?? raw.is_verified ?? false,
    avatarUrl: raw.avatarUrl || raw.avatar_url || undefined,
    presence: { online: true },
  }
}

/**
 * Production-ready HTTP implementation wired to Go backend
 */
export class HttpAuthService implements IAuthService {
  private client: ApiClient

  constructor(client: ApiClient = apiClient) {
    this.client = client
  }

  public async signIn(credentials: SignInCredentials): Promise<User> {
    const res = await this.client.post<{ user: BackendUserPayload; token?: string }>('/auth/login', {
      email: credentials.identifier,
      password: credentials.password,
    })
    // HttpOnly cookie session: token is never stored in localStorage
    this.client.setToken(null)
    if (typeof window !== 'undefined') {
      localStorage.removeItem('veza_token')
      if (res.user?.id) {
        localStorage.setItem('veza_user_id', res.user.id)
      }
    }
    return mapBackendUser(res.user)
  }

  public async signUp(data: SignUpData): Promise<SignUpResult> {
    const res = await this.client.post<{ user_id: string; message: string }>('/auth/register', {
      username: data.username,
      display_name: data.displayName,
      email: data.email,
      password: data.password,
    })
    return {
      userId: res.user_id,
      message: res.message,
    }
  }

  public async verifyEmail(userId: string, otp: string): Promise<User> {
    const res = await this.client.post<{ user: BackendUserPayload; token?: string }>('/auth/verify-email', {
      user_id: userId,
      otp,
    })
    // HttpOnly cookie session: token is never stored in localStorage
    this.client.setToken(null)
    if (typeof window !== 'undefined') {
      localStorage.removeItem('veza_token')
      if (res.user?.id) {
        localStorage.setItem('veza_user_id', res.user.id)
      }
    }
    return mapBackendUser(res.user)
  }

  public async resendVerification(email: string): Promise<{ success: boolean; message: string }> {
    const res = await this.client.post<{ message: string }>('/auth/resend-verification', { email })
    return { success: true, message: res.message }
  }

  public async signOut(): Promise<void> {
    try {
      await this.client.post('/auth/logout')
    } finally {
      this.client.setToken(null)
      if (typeof window !== 'undefined') {
        localStorage.removeItem('veza_token')
        localStorage.removeItem('veza_user_id')
      }
    }
  }

  public async getCurrentUser(): Promise<User | null> {
    try {
      // Legacy token migration:
      // If an existing session token is found in localStorage from previous versions,
      // pass it in the Authorization header to migrate and establish the HttpOnly session cookie.
      let legacyToken: string | null = null
      if (typeof window !== 'undefined') {
        legacyToken = localStorage.getItem('veza_token')
      }
      const options: { headers?: Record<string, string> } = {}
      if (legacyToken) {
        options.headers = { Authorization: `Bearer ${legacyToken}` }
      }

      const raw = await this.client.get<BackendUserPayload>('/auth/me', options)
        .catch(() => this.client.get<BackendUserPayload>('/users/me', options))

      if (raw?.id) {
        // Safe retirement of legacy token once server authenticated and set HttpOnly cookie
        if (legacyToken && typeof window !== 'undefined') {
          localStorage.removeItem('veza_token')
          this.client.setToken(null)
        }
        if (typeof window !== 'undefined') {
          localStorage.setItem('veza_user_id', raw.id)
        }
        return mapBackendUser(raw)
      }
      return null
    } catch {
      return null
    }
  }

  public async requestPasswordReset(email: string): Promise<{ success: boolean; message: string }> {
    const res = await this.client.post<{ message: string }>('/auth/forgot-password', { email })
    return { success: true, message: res.message }
  }

  public async resetPassword(email: string, otp: string, newPassword: string): Promise<{ success: boolean; message: string }> {
    const res = await this.client.post<{ message: string }>('/auth/reset-password', {
      email,
      otp,
      new_password: newPassword,
    })
    return { success: true, message: res.message }
  }

  public async getSessions(): Promise<SessionItem[]> {
    return this.client.get<SessionItem[]>('/auth/sessions')
  }

  public async revokeSession(sessionId: string): Promise<void> {
    await this.client.delete(`/auth/sessions/${sessionId}`)
  }

  public async deleteAccount(password: string, confirmation: string): Promise<DeleteAccountResult> {
    const res = await this.client.delete<DeleteAccountResult>('/account', {
      body: JSON.stringify({ password, confirmation }),
    })
    this.client.setToken(null)
    if (typeof window !== 'undefined') {
      localStorage.removeItem('veza_token')
      localStorage.removeItem('veza_user_id')
    }
    return res
  }
}
