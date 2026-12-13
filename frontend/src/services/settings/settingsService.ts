/**
 * Settings Service Contracts & Implementations
 */

import type { UserSettings } from '../../types/models'
import { apiClient, ApiClient } from '../api/apiClient.ts'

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

function toBackendSettings(settings: Partial<UserSettings>): Record<string, unknown> {
  const payload: Record<string, unknown> = {}
  if (settings.theme !== undefined) payload.theme = settings.theme
  if (settings.accentColor !== undefined) payload.accent_color = settings.accentColor
  if (settings.chatBackground !== undefined) payload.chat_background = settings.chatBackground
  if (settings.messageStyle !== undefined) payload.message_style = settings.messageStyle
  if (settings.fontSize !== undefined) payload.font_size = settings.fontSize
  if (settings.chatWidth !== undefined) payload.chat_width = settings.chatWidth
  if (settings.chatAnimations !== undefined) payload.chat_animations = settings.chatAnimations
  if (settings.readReceipts !== undefined) payload.read_receipts = settings.readReceipts
  if (settings.typingIndicator !== undefined) payload.typing_indicator = settings.typingIndicator
  if (settings.linkPreview !== undefined) payload.link_preview = settings.linkPreview
  if (settings.lastSeenVisibility !== undefined) payload.last_seen_visibility = settings.lastSeenVisibility
  if (settings.profilePhotoVisibility !== undefined) payload.profile_photo_visibility = settings.profilePhotoVisibility
  if (settings.bioVisibility !== undefined) payload.bio_visibility = settings.bioVisibility
  if (settings.autoDownloadPhotos !== undefined) payload.auto_download_photos = settings.autoDownloadPhotos
  if (settings.autoDownloadVideos !== undefined) payload.auto_download_videos = settings.autoDownloadVideos
  if (settings.autoDownloadDocuments !== undefined) payload.auto_download_documents = settings.autoDownloadDocuments
  if (settings.autoPlayMedia !== undefined) payload.auto_play_media = settings.autoPlayMedia
  return payload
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
    const updated = await this.client.put<BackendSettingsResponse>('/settings', toBackendSettings(settings))
    const mapped = mapToUserSettings(updated)
    if (typeof window !== 'undefined') {
      if (mapped.theme) localStorage.setItem('veza-theme', mapped.theme)
      if (mapped.accentColor) localStorage.setItem('veza-accent', mapped.accentColor)
      localStorage.setItem('veza_cached_settings', JSON.stringify(mapped))
    }
    return mapped
  }
}
