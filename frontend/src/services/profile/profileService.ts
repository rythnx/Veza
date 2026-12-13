/**
 * Profile Service Contracts & Implementations
 */

import type { User, BlockedUser, SessionItem } from '../../types/models'
import { apiClient, ApiClient, type UploadProgressEvent } from '../api/apiClient'

export interface IProfileService {
  getProfile(): Promise<User>
  updateProfile(data: Partial<User>): Promise<User>
  updateAvatar(file: File, onProgress?: (progress: UploadProgressEvent) => void, signal?: AbortSignal): Promise<{ avatarUrl: string }>
  getBlockedUsers?(): Promise<BlockedUser[]>
  blockUser?(userId: string): Promise<void>
  unblockUser?(userId: string): Promise<void>
  getSessions?(): Promise<SessionItem[]>
  revokeSession?(sessionId: string): Promise<void>
}

export class MockProfileService implements IProfileService {
  private user: User = {
    id: 'usr-rythnx-01',
    displayName: 'Rythnx',
    username: 'rythnx',
    tagline: '人は何を失って初めて、自分を知るのか。🍂',
    birthday: 'Jun 20',
    avatarUrl: '/assets/avatar-rythnx.png',
    presence: { online: true },
    isVerified: true,
  }

  public async getProfile(): Promise<User> {
    await new Promise((r) => setTimeout(r, 80))
    return { ...this.user }
  }

  public async updateProfile(data: Partial<User>): Promise<User> {
    await new Promise((r) => setTimeout(r, 120))
    this.user = { ...this.user, ...data }
    return { ...this.user }
  }

  public async updateAvatar(file: File): Promise<{ avatarUrl: string }> {
    await new Promise((r) => setTimeout(r, 150))
    const avatarUrl = URL.createObjectURL(file)
    this.user.avatarUrl = avatarUrl
    return { avatarUrl }
  }

  public async getBlockedUsers(): Promise<BlockedUser[]> {
    return []
  }

  public async blockUser(): Promise<void> {}

  public async unblockUser(): Promise<void> {}

  public async getSessions(): Promise<SessionItem[]> {
    return [
      {
        id: 'mock-session-1',
        current: true,
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 86400000 * 30).toISOString(),
      },
    ]
  }

  public async revokeSession(): Promise<void> {}
}

export class HttpProfileService implements IProfileService {
  private client: ApiClient

  constructor(client: ApiClient = apiClient) {
    this.client = client
  }

  public async getProfile(): Promise<User> {
    const res = await this.client.get<{
      id: string
      username: string
      email?: string
      display_name: string
      tagline?: string
      birthday?: string
      avatar_url?: string
      is_verified?: boolean
    }>('/auth/me')

    return {
      id: res.id,
      username: res.username,
      displayName: res.display_name || res.username,
      tagline: res.tagline || '',
      birthday: res.birthday || '',
      isVerified: res.is_verified,
      avatarUrl: res.avatar_url || undefined,
      presence: { online: true },
    }
  }

  public async updateProfile(data: Partial<User>): Promise<User> {
    const payload: { display_name?: string; tagline?: string; birthday?: string } = {}
    if (data.displayName !== undefined) payload.display_name = data.displayName
    if (data.tagline !== undefined) payload.tagline = data.tagline
    if (data.birthday !== undefined) payload.birthday = data.birthday

    const res = await this.client.patch<{
      id: string
      username: string
      display_name: string
      tagline?: string
      birthday?: string
      avatar_url?: string
      is_verified?: boolean
    }>('/users/me', payload)

    return {
      id: res.id,
      username: res.username,
      displayName: res.display_name || res.username,
      tagline: res.tagline || '',
      birthday: res.birthday || '',
      isVerified: res.is_verified,
      avatarUrl: res.avatar_url || undefined,
      presence: { online: true },
    }
  }

  public async updateAvatar(
    file: File,
    onProgress?: (progress: UploadProgressEvent) => void,
    signal?: AbortSignal
  ): Promise<{ avatarUrl: string }> {
    const formData = new FormData()
    formData.append('avatar', file)
    const res = await this.client.uploadWithProgress<{
      avatar_id: string
      avatar_url: string
      avatarUrl?: string
    }>('/users/me/avatar', formData, onProgress, signal)
    return { avatarUrl: res.avatarUrl || res.avatar_url }
  }

  public async getBlockedUsers(): Promise<BlockedUser[]> {
    return this.client.get<BlockedUser[]>('/users/blocked')
  }

  public async blockUser(userId: string): Promise<void> {
    await this.client.post(`/users/blocked/${encodeURIComponent(userId)}`)
  }

  public async unblockUser(userId: string): Promise<void> {
    await this.client.delete(`/users/blocked/${encodeURIComponent(userId)}`)
  }

  public async getSessions(): Promise<SessionItem[]> {
    return this.client.get<SessionItem[]>('/auth/sessions')
  }

  public async revokeSession(sessionId: string): Promise<void> {
    await this.client.delete(`/auth/sessions/${encodeURIComponent(sessionId)}`)
  }
}
