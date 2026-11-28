/**
 * VEZA Domain Models
 * Canonical data contracts shared across UI, services, and Go backend.
 */

export type Theme = 'dark' | 'light' | 'system'

export type MessageStatus = 'pending' | 'sent' | 'delivered' | 'read' | 'failed'

export interface AttachmentDetails {
  id?: string
  name: string
  size: string
  url?: string
  mimeType?: string
  key?: string
  nonce?: string
  isViewOnce?: boolean
  viewOnceConsumed?: boolean
  voiceDuration?: number
  waveform?: number[]
}

export interface ReactionSummary {
  reaction: string
  count: number
  users: string[]
  reactedByMe?: boolean
}

export interface ReplySnippet {
  id: string | number
  senderName?: string
  text: string
}

export interface Message {
  id: number | string
  conversationId?: number | string
  senderId?: string
  senderName?: string
  senderAvatarUrl?: string
  text: string
  time: string
  createdAt?: string
  mine: boolean
  read: boolean
  status?: MessageStatus
  attachment?: boolean
  attachmentDetails?: AttachmentDetails
  replyToId?: string
  replySnippet?: ReplySnippet
  isEdited?: boolean
  editedAt?: string
  deletedForAll?: boolean
  expiresAt?: string
  isViewOnce?: boolean
  viewOnceConsumed?: boolean
  isForwarded?: boolean
  forwardedFromSender?: string
  isPinned?: boolean
  pinnedAt?: string
  reactions?: ReactionSummary[]
  isVoice?: boolean
  voiceDuration?: number
  voiceWaveform?: number[]
  decryptionStatus?: 'decrypted' | 'pending' | 'key_unavailable' | 'unsupported_version' | 'invalid_signature' | 'auth_failed' | 'failed'
  decryptionError?: string
}

export interface UserPresence {
  online: boolean
  lastSeen?: string
  statusText?: string
}

export interface User {
  id: string
  displayName: string
  username: string
  email?: string
  tagline?: string
  birthday?: string
  isVerified?: boolean
  avatarUrl?: string
  presence?: UserPresence
  isDiscoverable?: boolean
  interests?: string
  createdAt?: string
}

export interface GroupMember {
  id: string
  username: string
  displayName: string
  tagline?: string
  avatarUrl?: string
  avatarFileId?: string
  role: 'owner' | 'admin' | 'member' | string
  joinedAt?: string
}

export interface ChatFolder {
  id: string
  userId?: string
  name: string
  icon?: string
  position?: number
  conversationIds: string[]
  createdAt?: string
}

export interface Conversation {
  id: number | string
  otherUserId?: string
  name: string
  initials: string
  color: string
  online: boolean
  isVerified?: boolean
  isSaved?: boolean
  isGroup?: boolean
  isArchived?: boolean
  title?: string
  description?: string
  isPublic?: boolean
  avatarFileId?: string
  memberCount?: number
  memberLimit?: number
  myRole?: 'owner' | 'admin' | 'member' | string
  creatorId?: string
  disappearingDuration?: number
  avatarUrl?: string
  preview: string
  time: string
  unread: number
  typing?: boolean
  messages: Message[]
  pinnedMessages?: Message[]
}

export type AccentColor =
  | 'champagne'
  | 'rose'
  | 'lavender'
  | 'blue'
  | 'mint'
  | 'gold'
  | 'peach'
  | 'purple'

export type MessageStyle = 'rounded' | 'bubble'
export type FontSize = 'small' | 'medium' | 'large'
export type ChatWidth = 'compact' | 'medium' | 'wide'
export type PrivacyVisibility = 'everyone' | 'contacts' | 'nobody'
export type AutoDownloadMode = 'always' | 'wifi' | 'never'

export interface UserSettings {
  theme: Theme
  accentColor?: AccentColor
  chatBackground?: string
  messageStyle?: MessageStyle
  fontSize?: FontSize
  chatWidth?: ChatWidth
  chatAnimations?: boolean
  readReceipts?: boolean
  typingIndicator?: boolean
  linkPreview?: boolean
  lastSeenVisibility?: PrivacyVisibility
  profilePhotoVisibility?: PrivacyVisibility
  bioVisibility?: PrivacyVisibility
  autoDownloadPhotos?: AutoDownloadMode
  autoDownloadVideos?: AutoDownloadMode
  autoDownloadDocuments?: AutoDownloadMode
  compactSpacing?: boolean
  presenceVisible?: boolean
  autoPlayMedia?: boolean
  language?: string
}

export interface BlockedUser {
  id: string
  username: string
  displayName: string
  tagline?: string
  birthday?: string
  avatarUrl?: string
}

export interface SessionItem {
  id: string
  current: boolean
  deviceName?: string
  userAgent?: string
  ipAddress?: string
  createdAt: string
  lastActiveAt?: string
  expiresAt: string
}
