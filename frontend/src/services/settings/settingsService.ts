/**
 * Settings Service Contracts & Implementations
 */

import type { UserSettings } from '../../types/models'
import { apiClient, ApiClient } from '../api/apiClient'

export interface ISettingsService {
  getSettings(): Promise<UserSettings>
  updateSettings(settings: Partial<UserSettings>): Promise<UserSettings>
}

const defaultSettings: UserSettings = {
  theme: 'dark',
  accentColor: 'champagne',
  chatBackground: 'default',
  messageStyle: 'rounded',
  fontSize: 'medium',
  chatWidth: 'medium',
  chatAnimations: true,
  readReceipts: true,
  typingIndicator: true,
  linkPreview: true,
  lastSeenVisibility: 'everyone',
  profilePhotoVisibility: 'everyone',
  bioVisibility: 'everyone',
  autoDownloadPhotos: 'wifi',
  autoDownloadVideos: 'wifi',
  autoDownloadDocuments: 'wifi',
  compactSpacing: false,
  presenceVisible: true,
  autoPlayMedia: true,
  language: 'English',
}

export class MockSettingsService implements ISettingsService {
  private settings: UserSettings = {
    ...defaultSettings,
    theme:
      ((typeof window !== 'undefined'
        ? localStorage.getItem('veza-theme')
        : null) as UserSettings['theme']) || 'dark',
    accentColor:
      ((typeof window !== 'undefined'
        ? localStorage.getItem('veza-accent')
        : null) as UserSettings['accentColor']) || 'champagne',
  }

  public async getSettings(): Promise<UserSettings> {
    await new Promise((r) => setTimeout(r, 60))
    return { ...this.settings }
  }

  public async updateSettings(updates: Partial<UserSettings>): Promise<UserSettings> {
    await new Promise((r) => setTimeout(r, 80))
    this.settings = { ...this.settings, ...updates }
    if (updates.theme && typeof window !== 'undefined') {
      localStorage.setItem('veza-theme', updates.theme)
    }
    if (updates.accentColor && typeof window !== 'undefined') {
      localStorage.setItem('veza-accent', updates.accentColor)
    }
    return { ...this.settings }
  }
}

interface BackendSettingsResponse {
  theme?: string
  accent_color?: string
  accentColor?: string
  chat_background?: string
  chatBackground?: string
  message_style?: string
  messageStyle?: string
  font_size?: string
  fontSize?: string
  chat_width?: string
  chatWidth?: string
  chat_animations?: boolean
  chatAnimations?: boolean
  read_receipts?: boolean
  readReceipts?: boolean
  typing_indicator?: boolean
  typingIndicator?: boolean
  link_preview?: boolean
  linkPreview?: boolean
  last_seen_visibility?: string
  lastSeenVisibility?: string
  profile_photo_visibility?: string
  profilePhotoVisibility?: string
  bio_visibility?: string
  bioVisibility?: string
  auto_download_photos?: string
  autoDownloadPhotos?: string
  auto_download_videos?: string
  autoDownloadVideos?: string
  auto_download_documents?: string
  autoDownloadDocuments?: string
}

function mapToUserSettings(raw: BackendSettingsResponse): UserSettings {
  return {
    ...defaultSettings,
    theme: (raw.theme as UserSettings['theme']) || 'dark',
    accentColor: ((raw.accent_color || raw.accentColor) as UserSettings['accentColor']) || 'champagne',
    chatBackground: raw.chat_background || raw.chatBackground || 'default',
    messageStyle: (raw.message_style || raw.messageStyle || 'rounded') as UserSettings['messageStyle'],
    fontSize: (raw.font_size || raw.fontSize || 'medium') as UserSettings['fontSize'],
    chatWidth: (raw.chat_width || raw.chatWidth || 'medium') as UserSettings['chatWidth'],
    chatAnimations: raw.chat_animations !== undefined ? raw.chat_animations : (raw.chatAnimations !== undefined ? raw.chatAnimations : true),
    readReceipts: raw.read_receipts !== undefined ? raw.read_receipts : (raw.readReceipts !== undefined ? raw.readReceipts : true),
    typingIndicator: raw.typing_indicator !== undefined ? raw.typing_indicator : (raw.typingIndicator !== undefined ? raw.typingIndicator : true),
    linkPreview: raw.link_preview !== undefined ? raw.link_preview : (raw.linkPreview !== undefined ? raw.linkPreview : true),
    lastSeenVisibility: (raw.last_seen_visibility || raw.lastSeenVisibility || 'everyone') as UserSettings['lastSeenVisibility'],
    profilePhotoVisibility: (raw.profile_photo_visibility || raw.profilePhotoVisibility || 'everyone') as UserSettings['profilePhotoVisibility'],
    bioVisibility: (raw.bio_visibility || raw.bioVisibility || 'everyone') as UserSettings['bioVisibility'],
    autoDownloadPhotos: (raw.auto_download_photos || raw.autoDownloadPhotos || 'wifi') as UserSettings['autoDownloadPhotos'],
    autoDownloadVideos: (raw.auto_download_videos || raw.autoDownloadVideos || 'wifi') as UserSettings['autoDownloadVideos'],
    autoDownloadDocuments: (raw.auto_download_documents || raw.autoDownloadDocuments || 'wifi') as UserSettings['autoDownloadDocuments'],
  }
}

export class HttpSettingsService implements ISettingsService {
  private client: ApiClient

  constructor(client: ApiClient = apiClient) {
    this.client = client
  }

  public async getSettings(): Promise<UserSettings> {
    try {
      const data = await this.client.get<BackendSettingsResponse>('/settings')
      const mapped = mapToUserSettings(data)
      if (typeof window !== 'undefined') {
        localStorage.setItem('veza_cached_settings', JSON.stringify(mapped))
      }
      return mapped
    } catch {
      // Fallback to local storage if offline
      if (typeof window !== 'undefined') {
        const cached = localStorage.getItem('veza_cached_settings')
        if (cached) {
          try {
            return JSON.parse(cached)
          } catch {
            // Ignore corrupted cached JSON
          }
        }
      }
      const localTheme = (typeof window !== 'undefined' ? localStorage.getItem('veza-theme') : null) as UserSettings['theme'] | null
      const localAccent = (typeof window !== 'undefined' ? localStorage.getItem('veza-accent') : null) as UserSettings['accentColor'] | null
      return {
        ...defaultSettings,
        ...(localTheme ? { theme: localTheme } : {}),
        ...(localAccent ? { accentColor: localAccent } : {}),
      }
    }
  }

  public async updateSettings(settings: Partial<UserSettings>): Promise<UserSettings> {
    if (settings.theme && typeof window !== 'undefined') {
      localStorage.setItem('veza-theme', settings.theme)
    }
    if (settings.accentColor && typeof window !== 'undefined') {
      localStorage.setItem('veza-accent', settings.accentColor)
    }
    try {
      const updated = await this.client.put<BackendSettingsResponse>('/settings', settings)
      const mapped = mapToUserSettings(updated)
      if (typeof window !== 'undefined') {
        localStorage.setItem('veza_cached_settings', JSON.stringify(mapped))
      }
      return mapped
    } catch {
      return { ...defaultSettings, ...settings }
    }
  }
}
