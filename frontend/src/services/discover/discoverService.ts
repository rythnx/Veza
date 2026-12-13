/**
 * VEZA Discover & Exploration Service
 * Connects directly to backend /api/v1/discover endpoints.
 */

import { apiClient, ApiClient } from '../api/apiClient.ts'

export interface DiscoverPerson {
  id: string
  username: string
  display_name: string
  displayName?: string
  tagline: string
  avatar_url?: string
  avatarUrl?: string
  avatar_file_id?: string
  is_verified: boolean
  isVerified?: boolean
  interests: string[]
  mutual_groups_count: number
  mutualGroupsCount?: number
  match_reason: string
  matchReason?: string
  created_at: string
}

export interface DiscoverGroup {
  id: string
  title: string
  description: string
  avatar_url?: string
  avatarUrl?: string
  avatar_file_id?: string
  member_count: number
  memberCount?: number
  member_limit: number
  memberLimit?: number
  is_public: boolean
  isPublic?: boolean
  is_member: boolean
  isMember?: boolean
  created_at: string
}

export interface SearchResults {
  people: DiscoverPerson[]
  groups: DiscoverGroup[]
}

export interface DiscoverPreferences {
  is_discoverable: boolean
  interests: string[]
}

export const defaultMockPeople: DiscoverPerson[] = [
  {
    id: 'usr-clara-01',
    username: 'claradev',
    display_name: 'Clara Oswald',
    displayName: 'Clara Oswald',
    tagline: 'Cryptography & Distributed Systems Engineer',
    is_verified: true,
    isVerified: true,
    interests: ['Cryptography', 'Go', 'Distributed Systems', 'Privacy'],
    mutual_groups_count: 3,
    mutualGroupsCount: 3,
    match_reason: 'Shares 3 interests: Cryptography, Distributed Systems, Privacy',
    matchReason: 'Shares 3 interests: Cryptography, Distributed Systems, Privacy',
    created_at: new Date().toISOString(),
  },
  {
    id: 'usr-julian-02',
    username: 'julian',
    display_name: 'Julian Thorne',
    displayName: 'Julian Thorne',
    tagline: 'UI/UX Architect & Minimalist Type Designer',
    is_verified: true,
    isVerified: true,
    interests: ['UI/UX', 'Typography', 'Design Systems', 'Dark Mode'],
    mutual_groups_count: 2,
    mutualGroupsCount: 2,
    match_reason: 'Shares 2 mutual groups & Design interest',
    matchReason: 'Shares 2 mutual groups & Design interest',
    created_at: new Date().toISOString(),
  },
  {
    id: 'usr-elena-03',
    username: 'elena',
    display_name: 'Elena Rostova',
    displayName: 'Elena Rostova',
    tagline: 'Staff Security Engineer | E2EE Protocol Auditor',
    is_verified: true,
    isVerified: true,
    interests: ['Information Security', 'Double Ratchet', 'Zero Knowledge'],
    mutual_groups_count: 4,
    mutualGroupsCount: 4,
    match_reason: 'In your contacts & active contributor',
    matchReason: 'In your contacts & active contributor',
    created_at: new Date().toISOString(),
  },
  {
    id: 'usr-marcus-04',
    username: 'marcus',
    display_name: 'Marcus Chen',
    displayName: 'Marcus Chen',
    tagline: 'Systems Architect · Low-Latency Networks',
    is_verified: false,
    isVerified: false,
    interests: ['Networking', 'WebSockets', 'Go', 'Performance'],
    mutual_groups_count: 1,
    mutualGroupsCount: 1,
    match_reason: 'Shares common interest: Go & Networking',
    matchReason: 'Shares common interest: Go & Networking',
    created_at: new Date().toISOString(),
  },
]

export const defaultMockGroups: DiscoverGroup[] = [
  {
    id: 'grp-crypto-01',
    title: 'Zero-Knowledge & Privacy Research',
    description: 'Deep discussions on zero-knowledge proofs, Signal protocol evolutions, and sovereign identity.',
    member_count: 142,
    memberCount: 142,
    member_limit: 500,
    memberLimit: 500,
    is_public: true,
    isPublic: true,
    is_member: false,
    isMember: false,
    created_at: new Date().toISOString(),
  },
  {
    id: 'grp-design-02',
    title: 'Luxury Interface Architecture',
    description: 'Designers and engineers crafting tranquil, high-craft digital sanctuaries and minimalist palettes.',
    member_count: 89,
    memberCount: 89,
    member_limit: 250,
    memberLimit: 250,
    is_public: true,
    isPublic: true,
    is_member: false,
    isMember: false,
    created_at: new Date().toISOString(),
  },
  {
    id: 'grp-veza-03',
    title: 'VEZA Community Contributors',
    description: 'Open ecosystem contributors discussing protocol extensions, cloud storage adapters, and SDKs.',
    member_count: 318,
    memberCount: 318,
    member_limit: 1000,
    memberLimit: 1000,
    is_public: true,
    isPublic: true,
    is_member: true,
    isMember: true,
    created_at: new Date().toISOString(),
  },
]

function isMockDiscoverEnvironment(): boolean {
  const env = (import.meta as unknown as { env?: Record<string, unknown> })?.env
  if (env?.PROD) return false
  if (env?.VITE_USE_MOCK_SERVICES === 'true') return true
  if (typeof window !== 'undefined') {
    return (
      localStorage.getItem('veza_mock_mode') === 'true' ||
      new URLSearchParams(window.location.search).has('mock')
    )
  }
  return false
}

export class DiscoverService {
  private client: ApiClient
  private mockMode: boolean

  constructor(
    client: ApiClient = apiClient,
    mockMode: boolean = isMockDiscoverEnvironment()
  ) {
    this.client = client
    this.mockMode = mockMode
  }

  public async getPeople(limit = 20, offset = 0): Promise<DiscoverPerson[]> {
    try {
      const list = await this.client.get<DiscoverPerson[]>(`/discover/people?limit=${limit}&offset=${offset}`)
      if (Array.isArray(list)) {
        return list.map((p) => ({
          ...p,
          displayName: p.display_name || p.username,
          avatarUrl: p.avatar_url ? (p.avatar_url.startsWith('http') ? p.avatar_url : this.client.buildUrl(p.avatar_url)) : undefined,
          isVerified: p.is_verified,
          mutualGroupsCount: p.mutual_groups_count,
          matchReason: p.match_reason,
        }))
      }
      return []
    } catch (err) {
      if (!this.mockMode) throw err
      return defaultMockPeople.slice(offset, offset + limit)
    }
  }

  public async getGroups(limit = 20, offset = 0): Promise<DiscoverGroup[]> {
    try {
      const list = await this.client.get<DiscoverGroup[]>(`/discover/groups?limit=${limit}&offset=${offset}`)
      if (Array.isArray(list)) {
        return list.map((g) => ({
          ...g,
          avatarUrl: g.avatar_url ? (g.avatar_url.startsWith('http') ? g.avatar_url : this.client.buildUrl(g.avatar_url)) : undefined,
          memberCount: g.member_count,
          memberLimit: g.member_limit,
          isPublic: g.is_public,
          isMember: g.is_member,
        }))
      }
      return []
    } catch (err) {
      if (!this.mockMode) throw err
      return defaultMockGroups.slice(offset, offset + limit)
    }
  }

  public async search(query: string, category = 'all', limit = 20, offset = 0): Promise<SearchResults> {
    try {
      const res = await this.client.get<SearchResults>(
        `/discover/search?q=${encodeURIComponent(query)}&category=${encodeURIComponent(category)}&limit=${limit}&offset=${offset}`
      )
      return {
        people: (res?.people || []).map((p) => ({
          ...p,
          displayName: p.display_name || p.username,
          avatarUrl: p.avatar_url ? (p.avatar_url.startsWith('http') ? p.avatar_url : this.client.buildUrl(p.avatar_url)) : undefined,
          isVerified: p.is_verified,
          mutualGroupsCount: p.mutual_groups_count,
          matchReason: p.match_reason,
        })),
        groups: (res?.groups || []).map((g) => ({
          ...g,
          avatarUrl: g.avatar_url ? (g.avatar_url.startsWith('http') ? g.avatar_url : this.client.buildUrl(g.avatar_url)) : undefined,
          memberCount: g.member_count,
          memberLimit: g.member_limit,
          isPublic: g.is_public,
          isMember: g.is_member,
        })),
      }
    } catch (err) {
      if (!this.mockMode) throw err
    }

    const q = query.toLowerCase()
    const people = defaultMockPeople.filter((p) =>
      p.displayName?.toLowerCase().includes(q) ||
      p.tagline?.toLowerCase().includes(q) ||
      p.interests.some((i) => i.toLowerCase().includes(q))
    )
    const groups = defaultMockGroups.filter((g) =>
      g.title.toLowerCase().includes(q) ||
      g.description.toLowerCase().includes(q)
    )

    return {
      people: category === 'groups' ? [] : people.slice(offset, offset + limit),
      groups: category === 'people' ? [] : groups.slice(offset, offset + limit),
    }
  }

  public async hideRecommendation(targetUserId: string): Promise<void> {
    await this.client.post('/discover/hide', { target_user_id: targetUserId })
  }

  public async report(params: { targetUserId?: string; conversationId?: string; reason: string; details?: string }): Promise<void> {
    await this.client.post('/discover/report', {
      target_user_id: params.targetUserId,
      conversation_id: params.conversationId,
      reason: params.reason,
      details: params.details || '',
    })
  }

  public async getPreferences(): Promise<DiscoverPreferences> {
    return this.client.get<DiscoverPreferences>('/discover/preferences')
  }

  public async updatePreferences(params: { isDiscoverable?: boolean; interests?: string[] }): Promise<DiscoverPreferences> {
    return this.client.patch<DiscoverPreferences>('/discover/preferences', {
      is_discoverable: params.isDiscoverable,
      interests: params.interests,
    })
  }
}

export const discoverService = new DiscoverService()
