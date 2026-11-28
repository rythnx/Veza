/**
 * Users Service Contracts & Implementations
 * Handles searching discoverable registered VEZA users.
 */

import { apiClient, ApiClient } from '../api/apiClient'

export interface UserProfile {
  id: string
  username: string
  display_name: string
  tagline: string
  avatar_url?: string | null
  is_verified: boolean
  created_at: string
}

export interface IUsersService {
  searchUsers(query: string, limit?: number): Promise<UserProfile[]>
  getProfile(userId: string): Promise<UserProfile>
  blockUser(userId: string): Promise<void>
  unblockUser(userId: string): Promise<void>
}

/**
 * Mock implementation for local preview
 */
export class MockUsersService implements IUsersService {
  private registeredUsers: UserProfile[] = [
    {
      id: 'usr-elena-02',
      username: 'elena',
      display_name: 'Elena Rostova',
      tagline: 'Cryptography & Distributed Systems',
      avatar_url: null,
      is_verified: true,
      created_at: new Date().toISOString(),
    },
    {
      id: 'usr-marcus-03',
      username: 'marcus',
      display_name: 'Marcus Chen',
      tagline: 'Security Engineer & Auditor',
      avatar_url: null,
      is_verified: false,
      created_at: new Date().toISOString(),
    },
    {
      id: 'usr-sophia-04',
      username: 'sophia',
      display_name: 'Sophia Vance',
      tagline: 'Lead Designer · Luxury UI/UX',
      avatar_url: null,
      is_verified: true,
      created_at: new Date().toISOString(),
    },
    {
      id: 'usr-alex-05',
      username: 'alexander',
      display_name: 'Alexander Wright',
      tagline: 'Systems Architect',
      avatar_url: null,
      is_verified: true,
      created_at: new Date().toISOString(),
    },
  ]

  public async searchUsers(query: string, limit = 20): Promise<UserProfile[]> {
    await new Promise((r) => setTimeout(r, 60))
    const q = query.trim().toLowerCase().replace(/^@/, '')
    if (!q) return [...this.registeredUsers].slice(0, limit)
    return this.registeredUsers
      .filter((u) => u.username.toLowerCase().includes(q) || u.display_name.toLowerCase().includes(q))
      .slice(0, limit)
  }

  public async getProfile(userId: string): Promise<UserProfile> {
    await new Promise((r) => setTimeout(r, 80))
    const user = this.registeredUsers.find((u) => u.id === userId)
    if (!user) throw new Error('User not found')
    return user
  }

  public async blockUser(_userId: string): Promise<void> {
    await new Promise((r) => setTimeout(r, 60))
  }

  public async unblockUser(_userId: string): Promise<void> {
    await new Promise((r) => setTimeout(r, 60))
  }
}

/**
 * Production implementation connecting to Go backend (/api/v1/users/search)
 */
export class HttpUsersService implements IUsersService {
  private client: ApiClient

  constructor(client: ApiClient = apiClient) {
    this.client = client
  }

  public async searchUsers(query: string, limit = 20): Promise<UserProfile[]> {
    const q = query.trim().replace(/^@/, '')
    if (!q) return []
    return this.client.get<UserProfile[]>('/users/search', {
      params: { q, limit },
    })
  }

  public async getProfile(userId: string): Promise<UserProfile> {
    return this.client.get<UserProfile>(`/users/${userId}`)
  }

  public async blockUser(userId: string): Promise<void> {
    await this.client.post(`/users/blocked/${userId}`)
  }

  public async unblockUser(userId: string): Promise<void> {
    await this.client.delete(`/users/blocked/${userId}`)
  }
}
