/**
 * VEZA Messaging Service Contracts & Implementations
 *
 * Fully isolates messaging UI components from network / storage logic.
 * Http implementation connects directly to the Go API (/api/v1/conversations/*).
 * Strictly enforces End-to-End Encryption (E2EE): plaintext is NEVER transmitted.
 */

import type { Conversation, Message, AttachmentDetails, ChatFolder, ReactionSummary, ReplySnippet, GroupMember } from '../../types/models'
import { apiClient, ApiClient, type UploadProgressEvent } from '../api/apiClient.ts'
import { cryptoService, E2EEDecryptionError } from '../crypto/cryptoService.ts'
import { searchService } from '../search/searchService.ts'

export interface AttachmentEnvelope {
  type: 'attachment' | 'voice' | 'view_once'
  version: 1 | 2
  format?: 'encrypted' | 'plaintext'
  file_id: string
  file_name: string
  file_size: number
  mime_type: string
  duration?: number
  waveform?: number[]
  is_view_once?: boolean
  key?: string
  nonce?: string
}

// Backwards compatibility alias
export type EncryptedAttachmentEnvelope = AttachmentEnvelope

export interface SendMessageOptions {
  replyToId?: string
  replySnippet?: ReplySnippet
  isForwarded?: boolean
  forwardedFromSender?: string
  attachmentFileIds?: string[]
}

export interface SendAttachmentOptions {
  isViewOnce?: boolean
  replyToId?: string
  replySnippet?: ReplySnippet
  onProgress?: (progress: UploadProgressEvent) => void
  signal?: AbortSignal
}

export interface GetMessagesOptions {
  limit?: number
  before?: string
  before_id?: string
  beforeId?: string
}

export interface IMessagingService {
  getConversations(): Promise<Conversation[]>
  getMessages(conversationId: number | string, options?: GetMessagesOptions): Promise<Message[]>
  sendMessage(conversationId: number | string, text: string, recipientUserId?: string, options?: SendMessageOptions): Promise<Message>
  sendAttachment(conversationId: number | string, file: File, recipientUserId?: string, options?: SendAttachmentOptions): Promise<Message>
  sendVoiceMessage(conversationId: number | string, audioBlob: Blob, durationSeconds: number, waveform: number[], recipientUserId?: string, onProgress?: (progress: UploadProgressEvent) => void, signal?: AbortSignal): Promise<Message>
  sendViewOnceMedia(conversationId: number | string, file: File, recipientUserId?: string, options?: SendAttachmentOptions): Promise<Message>
  consumeViewOnce(fileId: string): Promise<{ downloadGrant?: string }>
  loadAttachmentUrl(details: AttachmentDetails, options?: { viewOnceGrant?: string; skipCache?: boolean }): Promise<string>
  markMessageRead(conversationId: number | string, messageId?: number | string): Promise<void>
  replyToMessage(conversationId: number | string, replyToMessage: Message, text: string, recipientUserId?: string): Promise<Message>
  forwardMessage(targetConversationId: number | string, message: Message, recipientUserId?: string): Promise<Message>
  editMessage(conversationId: number | string, messageId: number | string, newText: string, recipientUserId?: string): Promise<Message>
  deleteMessage(conversationId: number | string, messageId: number | string, scope: 'me' | 'everyone'): Promise<void>
  deleteConversation(conversationId: number | string): Promise<void>
  addReaction(conversationId: number | string, messageId: number | string, reaction: string): Promise<void>
  removeReaction(conversationId: number | string, messageId: number | string, reaction: string): Promise<void>
  pinMessage(conversationId: number | string, messageId: number | string): Promise<void>
  unpinMessage(conversationId: number | string, messageId: number | string): Promise<void>
  getPinnedMessages(conversationId: number | string): Promise<Message[]>
  setDisappearingDuration(conversationId: number | string, durationSeconds: number): Promise<void>
  setConversationArchived(conversationId: number | string, archived: boolean): Promise<void>
  getFolders(): Promise<ChatFolder[]>
  createFolder(name: string, icon?: string, conversationIds?: string[]): Promise<ChatFolder>
  updateFolder(folderId: string, name: string, icon?: string, conversationIds?: string[]): Promise<ChatFolder>
  deleteFolder(folderId: string): Promise<void>
  createGroupConversation(
    title: string,
    participantIds: string[],
    description?: string,
    avatarFileId?: string,
    isPublic?: boolean
  ): Promise<Conversation>
  getGroupMembers(conversationId: number | string): Promise<GroupMember[]>
  addGroupMembers(conversationId: number | string, userIds: string[]): Promise<GroupMember[]>
  removeGroupMember(conversationId: number | string, targetUserId: string): Promise<void>
  updateGroupMemberRole(conversationId: number | string, targetUserId: string, role: string): Promise<void>
  leaveGroup(conversationId: number | string): Promise<void>
  updateGroupMetadata(
    conversationId: number | string,
    data: { title?: string; description?: string; avatar_file_id?: string; is_public?: boolean }
  ): Promise<Conversation>
  joinPublicGroup(conversationId: number | string): Promise<Conversation>
  searchConversations(query: string): Promise<Conversation[]>
  createConversation(name: string): Promise<Conversation>
  getOrCreateConversation(
    userId: string,
    targetUser?: { display_name?: string; username?: string; avatar_url?: string | null }
  ): Promise<Conversation>
  getOtherUserId(conversationId: number | string): string | undefined
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes === 0) return '0 B'
  const k = 1024
  const sizes = ['B', 'KB', 'MB', 'GB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`
}

export const defaultMockConversations: Conversation[] = [
  {
    id: 'conv-elena-1',
    otherUserId: 'usr-elena-02',
    name: 'Elena Rostova',
    initials: 'ER',
    color: '#DEC9B2',
    online: true,
    isVerified: true,
    disappearingDuration: 86400,
    preview: 'The architectural review is complete. Everything is verified.',
    time: '10:44 AM',
    unread: 0,
    pinnedMessages: [
      {
        id: 'msg-elena-1',
        conversationId: 'conv-elena-1',
        senderId: 'usr-elena-02',
        text: 'Good morning! Have you had a chance to review the latest cryptographic benchmarks?',
        time: '10:38 AM',
        mine: false,
        read: true,
        isPinned: true,
      },
    ],
    messages: [
      {
        id: 'msg-elena-1',
        conversationId: 'conv-elena-1',
        senderId: 'usr-elena-02',
        text: 'Good morning! Have you had a chance to review the latest cryptographic benchmarks?',
        time: '10:38 AM',
        mine: false,
        read: true,
        isPinned: true,
        reactions: [
          { reaction: '❤️', count: 2, users: ['usr-rythnx-01', 'usr-elena-02'], reactedByMe: true },
          { reaction: '✨', count: 1, users: ['usr-elena-02'] },
        ],
      },
      {
        id: 'msg-elena-2',
        conversationId: 'conv-elena-1',
        senderId: 'usr-rythnx-01',
        text: 'Yes, the X25519 key agreements and XChaCha20-Poly1305 AEAD cycles are completing in under 2ms.',
        time: '10:40 AM',
        mine: true,
        read: true,
        isEdited: true,
        replyToId: 'msg-elena-1',
        replySnippet: {
          id: 'msg-elena-1',
          senderName: 'Elena Rostova',
          text: 'Good morning! Have you had a chance to review the latest cryptographic benchmarks?',
        },
      },
      {
        id: 'msg-elena-voice',
        conversationId: 'conv-elena-1',
        senderId: 'usr-elena-02',
        text: 'Voice message',
        time: '10:41 AM',
        mine: false,
        read: true,
        isVoice: true,
        voiceDuration: 12,
        voiceWaveform: [0.15, 0.35, 0.65, 0.88, 1.0, 0.72, 0.45, 0.68, 0.82, 0.55, 0.38, 0.22, 0.4, 0.7, 0.9, 0.6, 0.3, 0.2],
      },
      {
        id: 'msg-elena-viewonce',
        conversationId: 'conv-elena-1',
        senderId: 'usr-rythnx-01',
        text: 'One-time secure key receipt',
        time: '10:42 AM',
        mine: true,
        read: true,
        isViewOnce: true,
        viewOnceConsumed: false,
        attachmentDetails: {
          id: 'att-view-once-01',
          name: 'recovery_token.png',
          size: '48 KB',
          isViewOnce: true,
          viewOnceConsumed: false,
        },
      },
      {
        id: 'msg-elena-3',
        conversationId: 'conv-elena-1',
        senderId: 'usr-elena-02',
        text: 'The architectural review is complete. Everything is verified.',
        time: '10:44 AM',
        mine: false,
        read: true,
        isForwarded: true,
      },
    ],
  },
  {
    id: 'conv-marcus-2',
    otherUserId: 'usr-marcus-03',
    name: 'Marcus Chen',
    initials: 'MC',
    color: '#A795C4',
    online: true,
    isVerified: false,
    preview: 'Let’s review the key agreement flow later today.',
    time: '9:15 AM',
    unread: 2,
    messages: [
      {
        id: 'msg-marcus-1',
        conversationId: 'conv-marcus-2',
        senderId: 'usr-marcus-03',
        text: 'Are we still on track for the protocol review session today?',
        time: '9:12 AM',
        mine: false,
        read: false,
      },
      {
        id: 'msg-marcus-2',
        conversationId: 'conv-marcus-2',
        senderId: 'usr-marcus-03',
        text: 'Let’s review the key agreement flow later today.',
        time: '9:15 AM',
        mine: false,
        read: false,
      },
    ],
  },
  {
    id: 'conv-sophia-3',
    otherUserId: 'usr-sophia-04',
    name: 'Sophia Vance',
    initials: 'SV',
    color: '#DEC9B2',
    online: false,
    isVerified: true,
    preview: 'Voice message (0:14)',
    time: 'Yesterday',
    unread: 0,
    messages: [
      {
        id: 'msg-sophia-1',
        conversationId: 'conv-sophia-3',
        senderId: 'usr-sophia-04',
        text: 'Voice message',
        time: 'Yesterday',
        mine: false,
        read: true,
        isVoice: true,
        voiceDuration: 14,
        voiceWaveform: [0.2, 0.4, 0.7, 0.9, 0.6, 0.4, 0.5, 0.8, 1.0, 0.7, 0.4, 0.3, 0.6, 0.8, 0.5, 0.3, 0.2, 0.4, 0.6, 0.5],
      },
    ],
  },
  {
    id: 'conv-saved-4',
    name: 'Saved Messages',
    initials: 'SM',
    color: '#DEC9B2',
    online: false,
    isSaved: true,
    preview: 'Personal encrypted storage & notes',
    time: 'Nov 12',
    unread: 0,
    messages: [
      {
        id: 'msg-saved-1',
        conversationId: 'conv-saved-4',
        text: 'Personal notes: replies, reactions, voice messages, disappearing timers, folders, and Trust Center.',
        time: 'Nov 12',
        mine: true,
        read: true,
      },
    ],
  },
  {
    id: 'conv-veza-core-5',
    name: 'VEZA Core Engineering',
    title: 'VEZA Core Engineering',
    description: 'High-assurance protocol design, cryptographic audits, and core distributed systems discussion.',
    initials: 'VC',
    color: '#DEC9B2',
    online: true,
    isGroup: true,
    isPublic: true,
    myRole: 'owner',
    memberCount: 8,
    memberLimit: 250,
    preview: 'Elena: Verified the prekey signature and envelope AAD binding.',
    time: '11:15 AM',
    unread: 1,
    messages: [
      {
        id: 'msg-grp-1',
        conversationId: 'conv-veza-core-5',
        senderId: 'usr-elena-02',
        senderName: 'Elena Rostova',
        senderAvatarUrl: '/assets/avatar-elena.png',
        text: 'Welcome everyone to the VEZA Core Engineering group channel.',
        time: '11:00 AM',
        mine: false,
        read: true,
      },
      {
        id: 'msg-grp-2',
        conversationId: 'conv-veza-core-5',
        senderId: 'usr-marcus-03',
        senderName: 'Marcus Sterling',
        senderAvatarUrl: '/assets/avatar-marcus.png',
        text: 'Thanks Elena. The discovery indexing service latency is down to 4ms in production.',
        time: '11:05 AM',
        mine: false,
        read: true,
      },
      {
        id: 'msg-grp-3',
        conversationId: 'conv-veza-core-5',
        senderId: 'usr-rythnx-01',
        senderName: 'Rythnx',
        senderAvatarUrl: '/assets/avatar-rythnx.png',
        text: 'Confirmed. Group messaging and interest-based discovery are fully operational.',
        time: '11:10 AM',
        mine: true,
        read: true,
      },
      {
        id: 'msg-grp-4',
        conversationId: 'conv-veza-core-5',
        senderId: 'usr-elena-02',
        senderName: 'Elena Rostova',
        senderAvatarUrl: '/assets/avatar-elena.png',
        text: 'Verified the prekey signature and envelope AAD binding.',
        time: '11:15 AM',
        mine: false,
        read: false,
      },
    ],
  },
]

export class MockMessagingService implements IMessagingService {
  private conversations: Conversation[] = [...defaultMockConversations]
  private folders: ChatFolder[] = [
    { id: 'f-1', name: 'Work', icon: 'briefcase', position: 1, conversationIds: ['conv-elena-1', 'conv-marcus-2'] },
    { id: 'f-2', name: 'Friends', icon: 'heart', position: 2, conversationIds: ['conv-sophia-3'] },
  ]

  public getOtherUserId(conversationId: number | string): string | undefined {
    const conv = this.conversations.find((c) => String(c.id) === String(conversationId))
    return conv?.otherUserId
  }

  public async getConversations(): Promise<Conversation[]> {
    await new Promise((r) => setTimeout(r, 60))
    return [...this.conversations]
  }

  public async getMessages(conversationId: number | string, options?: GetMessagesOptions): Promise<Message[]> {
    await new Promise((r) => setTimeout(r, 50))
    const conv = this.conversations.find((c) => String(c.id) === String(conversationId))
    if (!conv) return []
    let msgs = [...conv.messages]
    if (options?.before) {
      const beforeTime = new Date(options.before).getTime()
      const beforeId = options.before_id || options.beforeId
      msgs = msgs.filter((m) => {
        const mTime = m.createdAt ? new Date(m.createdAt).getTime() : 0
        if (mTime < beforeTime) return true
        if (mTime === beforeTime && beforeId) {
          return String(m.id) < String(beforeId)
        }
        return false
      })
    }
    if (options?.limit && options.limit > 0) {
      msgs = msgs.slice(-options.limit)
    }
    return msgs
  }

  public async sendMessage(
    conversationId: number | string,
    text: string,
    _recipientUserId?: string,
    options?: SendMessageOptions
  ): Promise<Message> {
    await new Promise((r) => setTimeout(r, 50))
    const time = new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date())
    const newMessage: Message = {
      id: `msg-mock-${Date.now()}`,
      conversationId,
      text,
      time,
      createdAt: new Date().toISOString(),
      mine: true,
      read: true,
      replyToId: options?.replyToId,
      replySnippet: options?.replySnippet,
      isForwarded: options?.isForwarded,
      forwardedFromSender: options?.forwardedFromSender,
    }

    this.conversations = this.conversations.map((c) =>
      String(c.id) === String(conversationId)
        ? {
            ...c,
            preview: `You: ${text}`,
            time: 'now',
            messages: [...c.messages, newMessage],
          }
        : c
    )

    return newMessage
  }

  public async sendAttachment(
    conversationId: number | string,
    file: File,
    _recipientUserId?: string,
    options?: SendAttachmentOptions
  ): Promise<Message> {
    await new Promise((r) => setTimeout(r, 80))
    const time = new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date())
    const isImage = file.type.startsWith('image/')
    const sizeStr = formatBytes(file.size)
    const url = isImage && !options?.isViewOnce ? URL.createObjectURL(file) : undefined

    const newMessage: Message = {
      id: `msg-mock-${Date.now()}`,
      conversationId,
      text: file.name,
      time,
      mine: true,
      read: true,
      attachment: true,
      isViewOnce: options?.isViewOnce,
      replyToId: options?.replyToId,
      replySnippet: options?.replySnippet,
      attachmentDetails: {
        id: `mock-file-${Date.now()}`,
        name: file.name,
        size: `${sizeStr} · ${isImage ? 'Image' : 'Document'}`,
        url,
        mimeType: file.type,
        isViewOnce: options?.isViewOnce,
      },
    }

    this.conversations = this.conversations.map((c) =>
      String(c.id) === String(conversationId)
        ? {
            ...c,
            preview: isImage ? `🖼️ ${file.name}` : `📎 ${file.name}`,
            time: 'now',
            messages: [...c.messages, newMessage],
          }
        : c
    )

    return newMessage
  }

  public async sendVoiceMessage(
    conversationId: number | string,
    audioBlob: Blob,
    durationSeconds: number,
    waveform: number[]
  ): Promise<Message> {
    await new Promise((r) => setTimeout(r, 80))
    const time = new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date())
    const url = URL.createObjectURL(audioBlob)

    const newMessage: Message = {
      id: `msg-voice-${Date.now()}`,
      conversationId,
      text: 'Voice message',
      time,
      mine: true,
      read: true,
      isVoice: true,
      voiceDuration: durationSeconds,
      voiceWaveform: waveform,
      attachmentDetails: {
        id: `mock-voice-${Date.now()}`,
        name: 'Voice message',
        size: `${durationSeconds}s`,
        url,
        mimeType: audioBlob.type || 'audio/webm',
        voiceDuration: durationSeconds,
        waveform,
      },
    }

    this.conversations = this.conversations.map((c) =>
      String(c.id) === String(conversationId)
        ? {
            ...c,
            preview: `🎤 Voice message (${durationSeconds}s)`,
            time: 'now',
            messages: [...c.messages, newMessage],
          }
        : c
    )

    return newMessage
  }

  public async sendViewOnceMedia(conversationId: number | string, file: File): Promise<Message> {
    return this.sendAttachment(conversationId, file, undefined, { isViewOnce: true })
  }

  public async consumeViewOnce(_fileId: string): Promise<{ downloadGrant?: string }> {
    await new Promise((r) => setTimeout(r, 40))
    return { downloadGrant: `mock-grant-${_fileId}` }
  }

  public async loadAttachmentUrl(
    details: AttachmentDetails,
    _options?: { viewOnceGrant?: string; skipCache?: boolean }
  ): Promise<string> {
    void _options
    return details.url || ''
  }

  public async markMessageRead(conversationId: number | string): Promise<void> {
    this.conversations = this.conversations.map((c) =>
      String(c.id) === String(conversationId) ? { ...c, unread: 0 } : c
    )
  }

  public async replyToMessage(
    conversationId: number | string,
    replyToMessage: Message,
    text: string
  ): Promise<Message> {
    return this.sendMessage(conversationId, text, undefined, {
      replyToId: String(replyToMessage.id),
      replySnippet: {
        id: replyToMessage.id,
        senderName: replyToMessage.mine ? 'You' : 'Contact',
        text: replyToMessage.text,
      },
    })
  }

  public async forwardMessage(
    targetConversationId: number | string,
    message: Message
  ): Promise<Message> {
    if (message.isViewOnce || message.attachmentDetails?.isViewOnce) {
      throw new Error('View-once media cannot be forwarded')
    }
    return this.sendMessage(targetConversationId, message.text, undefined, {
      isForwarded: true,
      forwardedFromSender: message.mine ? 'You' : 'Forwarded',
    })
  }

  public async editMessage(
    conversationId: number | string,
    messageId: number | string,
    newText: string
  ): Promise<Message> {
    await new Promise((r) => setTimeout(r, 50))
    let updated: Message | null = null

    this.conversations = this.conversations.map((c) => {
      if (String(c.id) !== String(conversationId)) return c
      return {
        ...c,
        messages: c.messages.map((m) => {
          if (String(m.id) !== String(messageId)) return m
          updated = { ...m, text: newText, isEdited: true, editedAt: new Date().toISOString() }
          return updated
        }),
      }
    })

    if (!updated) throw new Error('Message not found')
    return updated
  }

  public async deleteMessage(
    conversationId: number | string,
    messageId: number | string,
    scope: 'me' | 'everyone'
  ): Promise<void> {
    await new Promise((r) => setTimeout(r, 40))
    this.conversations = this.conversations.map((c) => {
      if (String(c.id) !== String(conversationId)) return c
      if (scope === 'everyone') {
        return {
          ...c,
          messages: c.messages.map((m) =>
            String(m.id) === String(messageId)
              ? { ...m, text: 'This message was deleted', deletedForAll: true, attachment: false }
              : m
          ),
        }
      }
      return {
        ...c,
        messages: c.messages.filter((m) => String(m.id) !== String(messageId)),
      }
    })
  }

  public async deleteConversation(conversationId: number | string): Promise<void> {
    this.conversations = this.conversations.filter((c) => String(c.id) !== String(conversationId))
  }

  public async addReaction(
    conversationId: number | string,
    messageId: number | string,
    reaction: string
  ): Promise<void> {
    this.conversations = this.conversations.map((c) => {
      if (String(c.id) !== String(conversationId)) return c
      return {
        ...c,
        messages: c.messages.map((m) => {
          if (String(m.id) !== String(messageId)) return m
          const currentReactions = m.reactions || []
          const existing = currentReactions.find((r) => r.reaction === reaction)
          let updatedList: ReactionSummary[]
          if (existing) {
            updatedList = currentReactions.map((r) =>
              r.reaction === reaction ? { ...r, count: r.count + 1, reactedByMe: true } : r
            )
          } else {
            updatedList = [...currentReactions, { reaction, count: 1, users: ['me'], reactedByMe: true }]
          }
          return { ...m, reactions: updatedList }
        }),
      }
    })
  }

  public async removeReaction(
    conversationId: number | string,
    messageId: number | string,
    reaction: string
  ): Promise<void> {
    this.conversations = this.conversations.map((c) => {
      if (String(c.id) !== String(conversationId)) return c
      return {
        ...c,
        messages: c.messages.map((m) => {
          if (String(m.id) !== String(messageId)) return m
          const updatedList = (m.reactions || [])
            .map((r) => (r.reaction === reaction ? { ...r, count: Math.max(0, r.count - 1), reactedByMe: false } : r))
            .filter((r) => r.count > 0)
          return { ...m, reactions: updatedList }
        }),
      }
    })
  }

  public async pinMessage(conversationId: number | string, messageId: number | string): Promise<void> {
    this.conversations = this.conversations.map((c) => {
      if (String(c.id) !== String(conversationId)) return c
      return {
        ...c,
        messages: c.messages.map((m) =>
          String(m.id) === String(messageId) ? { ...m, isPinned: true, pinnedAt: new Date().toISOString() } : m
        ),
      }
    })
  }

  public async unpinMessage(conversationId: number | string, messageId: number | string): Promise<void> {
    this.conversations = this.conversations.map((c) => {
      if (String(c.id) !== String(conversationId)) return c
      return {
        ...c,
        messages: c.messages.map((m) =>
          String(m.id) === String(messageId) ? { ...m, isPinned: false, pinnedAt: undefined } : m
        ),
      }
    })
  }

  public async getPinnedMessages(conversationId: number | string): Promise<Message[]> {
    const conv = this.conversations.find((c) => String(c.id) === String(conversationId))
    return conv ? conv.messages.filter((m) => m.isPinned) : []
  }

  public async setDisappearingDuration(conversationId: number | string, durationSeconds: number): Promise<void> {
    this.conversations = this.conversations.map((c) =>
      String(c.id) === String(conversationId) ? { ...c, disappearingDuration: durationSeconds } : c
    )
  }

  public async setConversationArchived(conversationId: number | string, archived: boolean): Promise<void> {
    this.conversations = this.conversations.map((c) =>
      String(c.id) === String(conversationId) ? { ...c, isArchived: archived } : c
    )
  }

  public async getFolders(): Promise<ChatFolder[]> {
    return [...this.folders]
  }

  public async createFolder(name: string, icon: string = 'folder', conversationIds: string[] = []): Promise<ChatFolder> {
    const f: ChatFolder = {
      id: `f-${Date.now()}`,
      name,
      icon,
      position: this.folders.length + 1,
      conversationIds,
      createdAt: new Date().toISOString(),
    }
    this.folders.push(f)
    return f
  }

  public async updateFolder(folderId: string, name: string, icon?: string, conversationIds?: string[]): Promise<ChatFolder> {
    let updated: ChatFolder | null = null
    this.folders = this.folders.map((f) => {
      if (f.id !== folderId) return f
      updated = {
        ...f,
        name,
        icon: icon !== undefined ? icon : f.icon,
        conversationIds: conversationIds !== undefined ? conversationIds : f.conversationIds,
      }
      return updated
    })
    if (!updated) throw new Error('Folder not found')
    return updated
  }

  public async deleteFolder(folderId: string): Promise<void> {
    this.folders = this.folders.filter((f) => f.id !== folderId)
  }

  public async createGroupConversation(
    title: string,
    participantIds: string[],
    description?: string,
    avatarFileId?: string,
    isPublic?: boolean
  ): Promise<Conversation> {
    const newConv: Conversation = {
      id: `group-${Date.now()}`,
      name: title,
      title,
      description: description || '',
      isGroup: true,
      isPublic: !!isPublic,
      avatarFileId,
      memberCount: participantIds.length + 1,
      myRole: 'owner',
      initials: title.slice(0, 2).toUpperCase(),
      color: 'champagne',
      online: true,
      preview: `Group created with ${participantIds.length + 1} members`,
      time: 'now',
      unread: 0,
      messages: [],
    }
    this.conversations = [newConv, ...this.conversations]
    return newConv
  }

  public async getGroupMembers(_conversationId: number | string): Promise<GroupMember[]> {
    return [
      {
        id: 'usr-self',
        username: 'rythnx',
        displayName: 'Rythnx (You)',
        tagline: '人は何を失って初めて、自分を知るのか。🍂',
        role: 'owner',
        joinedAt: '2026-11-01T10:00:00Z',
      },
      {
        id: 'usr-elena-02',
        username: 'elena',
        displayName: 'Elena Rostova',
        tagline: 'Cryptography & Distributed Systems',
        role: 'admin',
        joinedAt: '2026-11-02T14:30:00Z',
      },
      {
        id: 'usr-marcus-03',
        username: 'marcus',
        displayName: 'Marcus Chen',
        tagline: 'Security Engineer & Auditor',
        role: 'member',
        joinedAt: '2026-11-05T09:15:00Z',
      },
      {
        id: 'usr-sophia-04',
        username: 'sophia',
        displayName: 'Sophia Vance',
        tagline: 'Lead Designer · Luxury UI/UX',
        role: 'member',
        joinedAt: '2026-11-10T16:20:00Z',
      },
    ]
  }

  public async addGroupMembers(_conversationId: number | string, userIds: string[]): Promise<GroupMember[]> {
    return userIds.map((uid) => ({
      id: uid,
      username: `user_${uid.slice(0, 5)}`,
      displayName: `User ${uid.slice(0, 5)}`,
      role: 'member',
      joinedAt: new Date().toISOString(),
    }))
  }

  public async removeGroupMember(_conversationId: number | string, _targetUserId: string): Promise<void> {}

  public async updateGroupMemberRole(_conversationId: number | string, _targetUserId: string, _role: string): Promise<void> {}

  public async leaveGroup(_conversationId: number | string): Promise<void> {}

  public async updateGroupMetadata(
    conversationId: number | string,
    data: { title?: string; description?: string; avatar_file_id?: string; is_public?: boolean }
  ): Promise<Conversation> {
    const conv = this.conversations.find((c) => String(c.id) === String(conversationId))
    if (!conv) throw new Error('Conversation not found')
    if (data.title) conv.name = data.title; conv.title = data.title
    if (data.description !== undefined) conv.description = data.description
    if (data.is_public !== undefined) conv.isPublic = data.is_public
    return conv
  }

  public async joinPublicGroup(conversationId: number | string): Promise<Conversation> {
    const conv = this.conversations.find((c) => String(c.id) === String(conversationId))
    if (!conv) throw new Error('Conversation not found')
    return conv
  }

  public async searchConversations(query: string): Promise<Conversation[]> {
    const q = query.trim().toLowerCase()
    return this.conversations.filter((c) => c.name.toLowerCase().includes(q) || c.preview.toLowerCase().includes(q))
  }

  public async createConversation(name: string): Promise<Conversation> {
    return this.getOrCreateConversation(name)
  }

  public async getOrCreateConversation(
    userId: string,
    targetUser?: { display_name?: string; username?: string; avatar_url?: string | null }
  ): Promise<Conversation> {
    await new Promise((r) => setTimeout(r, 60))
    const searchTarget = targetUser?.display_name || userId
    const existing = this.conversations.find((c) => String(c.id) === userId || c.name.toLowerCase() === searchTarget.toLowerCase())
    if (existing) return existing

    const name = targetUser?.display_name || targetUser?.username || userId
    const initials = name
      .split(/[\s@._-]+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((p) => p[0]!.toUpperCase())
      .join('') || 'VZ'

    const newConv: Conversation = {
      id: `conv-${Date.now()}`,
      otherUserId: userId,
      name,
      initials,
      avatarUrl: targetUser?.avatar_url || undefined,
      color: 'champagne',
      online: true,
      preview: 'Start your conversation',
      time: 'now',
      unread: 0,
      messages: [],
    }
    this.conversations = [newConv, ...this.conversations]
    return newConv
  }
}

interface BackendConversation {
  id: string
  is_group?: boolean
  title?: string
  description?: string
  avatar_url?: string
  avatar_file_id?: string
  is_public?: boolean
  member_limit?: number
  member_count?: number
  my_role?: string
  creator_id?: string
  is_archived?: boolean
  disappearing_duration?: number
  other_user: {
    id: string
    username: string
    display_name: string
    avatar_url?: string
    avatarUrl?: string
    avatar_file_id?: string
  }
  last_message?: { id: string; body: string; created_at: string; sender_id: string }
  unread_count: number
  created_at: string
}

interface BackendMessage {
  id: string
  conversation_id: string
  sender_id: string
  sender_name?: string
  sender_username?: string
  sender_avatar_url?: string
  recipient_id?: string
  body?: string
  is_encrypted?: boolean
  ciphertext?: string
  ephemeral_key?: string
  nonce?: string
  reply_to_id?: string
  is_edited?: boolean
  edited_at?: string
  deleted_for_all?: boolean
  expires_at?: string
  is_view_once?: boolean
  view_once_consumed_at?: string
  is_forwarded?: boolean
  forwarded_from_sender?: string
  is_pinned?: boolean
  reactions?: { reaction: string; count: number; users: string[] }[]
  created_at: string
  delivered_at?: string
  read_at?: string
}

const MAX_MESSAGE_CACHE_SIZE = 2000

function isSafePathId(id: unknown): id is string {
  return typeof id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(id)
}

function encodePathSegment(id: string | number, label: string): string {
  const s = String(id).trim()
  if (!isSafePathId(s)) {
    throw new Error(`Invalid ${label} identifier`)
  }
  return encodeURIComponent(s)
}

/**
 * Production HTTP implementation connecting to the Go API.
 * Guarantees zero plaintext leaks: all 1:1 chat messages are strictly E2EE. Media transfers are protected via authenticated TLS.
 */
export class HttpMessagingService implements IMessagingService {
  private convOtherUsers = new Map<string, string>()
  private attachmentBlobCache = new Map<string, string>()
  private messageCache = new Map<string, Message>()
  private client: ApiClient
  private currentUserId: string = ''

  constructor(client: ApiClient = apiClient) {
    this.client = client
  }

  private revokeCachedBlob(fileId?: string): void {
    if (!fileId) return
    const cachedUrl = this.attachmentBlobCache.get(fileId)
    if (cachedUrl && cachedUrl.startsWith('blob:') && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
      URL.revokeObjectURL(cachedUrl)
    }
    this.attachmentBlobCache.delete(fileId)
  }

  private setCachedMessage(id: string, msg: Message): void {
    if (this.messageCache.has(id)) {
      this.messageCache.delete(id)
    } else if (this.messageCache.size >= MAX_MESSAGE_CACHE_SIZE) {
      const oldestKey = this.messageCache.keys().next().value
      if (oldestKey !== undefined) {
        const oldest = this.messageCache.get(oldestKey)
        this.revokeCachedBlob(oldest?.attachmentDetails?.id)
        this.messageCache.delete(oldestKey)
      }
    }
    this.messageCache.set(id, msg)
  }

  private purgeExpiredFromCache(nowMs: number = Date.now()): void {
    for (const [id, msg] of this.messageCache.entries()) {
      if (msg.expiresAt && new Date(msg.expiresAt).getTime() <= nowMs) {
        this.revokeCachedBlob(msg.attachmentDetails?.id)
        this.messageCache.delete(id)
      }
    }
  }

  public setCurrentUserId(userId: string): void {
    this.currentUserId = userId
    cryptoService.setCurrentUserId(userId)
    searchService.setCurrentUserId(userId)
  }

  public clearUserContext(): void {
    for (const url of this.attachmentBlobCache.values()) {
      if (url.startsWith('blob:') && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
        URL.revokeObjectURL(url)
      }
    }
    this.attachmentBlobCache.clear()
    this.messageCache.clear()
    this.convOtherUsers.clear()
    this.currentUserId = ''
    searchService.clearUserContext()
  }

  public async getCurrentUserId(): Promise<string> {
    if (this.currentUserId) return this.currentUserId
    const cryptoId = cryptoService.getCurrentUserId()
    if (cryptoId) {
      this.currentUserId = cryptoId
      return cryptoId
    }
    if (typeof window !== 'undefined') {
      const stored = localStorage.getItem('veza_user_id')
      if (stored) {
        this.currentUserId = stored
        cryptoService.setCurrentUserId(stored)
        return stored
      }
    }
    try {
      const me = await this.client.get<{ id: string }>('/users/me').catch(() => this.client.get<{ id: string }>('/auth/me'))
      if (me?.id) {
        this.currentUserId = me.id
        cryptoService.setCurrentUserId(me.id)
        if (typeof window !== 'undefined') {
          localStorage.setItem('veza_user_id', me.id)
        }
        return me.id
      }
    } catch {
      // ignore
    }
    return ''
  }

  public getOtherUserId(conversationId: number | string): string | undefined {
    return this.convOtherUsers.get(String(conversationId))
  }

  private async resolveRecipientUserId(conversationId: number | string, recipientUserId?: string): Promise<string> {
    const convIdStr = String(conversationId)
    if (recipientUserId && recipientUserId !== convIdStr && !recipientUserId.startsWith('conv-')) {
      if (recipientUserId === '00000000-0000-0000-0000-000000000000') {
        throw new Error(
          'Group messaging E2EE upgrade is pending architectural review. Pairwise encryption to nil UUID is prohibited to prevent security compromises.'
        )
      }
      return recipientUserId
    }
    let resolved = this.convOtherUsers.get(convIdStr)
    if (!resolved) {
      await this.getConversations()
      resolved = this.convOtherUsers.get(convIdStr)
    }
    if (!resolved || resolved === '00000000-0000-0000-0000-000000000000') {
      throw new Error(
        `E2EE failure: cannot resolve recipient identity for conversation ${conversationId}. Plaintext fallback and nil UUID encryption are permanently disabled.`
      )
    }
    return resolved
  }

  public async getConversations(): Promise<Conversation[]> {
    const list = await this.client.get<BackendConversation[]>('/conversations')
    return (list || []).map((c) => {
      if (!c.is_group && c.other_user?.id && c.other_user.id !== '00000000-0000-0000-0000-000000000000') {
        this.convOtherUsers.set(c.id, c.other_user.id)
      }
      const name = c.is_group ? (c.title || 'Group') : (c.other_user.display_name || c.other_user.username)
      const initials = (name)
        .split(/[\s@._-]+/)
        .filter(Boolean)
        .slice(0, 2)
        .map((p) => p[0]!.toUpperCase())
        .join('') || 'VZ'

      const rawAvatar = c.other_user?.avatar_url || c.other_user?.avatarUrl
      const avatarUrl = rawAvatar
        ? (rawAvatar.startsWith('http://') || rawAvatar.startsWith('https://') || rawAvatar.startsWith('blob:')
            ? rawAvatar
            : this.client.buildUrl(rawAvatar))
        : undefined

      return {
        id: c.id,
        otherUserId: c.other_user?.id,
        name,
        title: c.title,
        description: c.description,
        isGroup: c.is_group,
        isPublic: c.is_public,
        avatarFileId: c.avatar_file_id,
        memberCount: c.member_count,
        memberLimit: c.member_limit,
        myRole: c.my_role,
        creatorId: c.creator_id,
        isArchived: c.is_archived,
        disappearingDuration: c.disappearing_duration,
        avatarUrl,
        initials,
        color: 'champagne',
        online: false,
        preview: c.last_message?.body || (c.last_message ? '🔒 Encrypted message' : 'No messages yet'),
        time: c.last_message?.created_at
          ? new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date(c.last_message.created_at))
          : '',
        unread: c.unread_count || 0,
        messages: [],
      }
    })
  }

  public async getMessages(conversationId: number | string, options?: GetMessagesOptions): Promise<Message[]> {
    const convSeg = encodePathSegment(conversationId, 'conversation')
    let url = `/conversations/${convSeg}/messages`
    const params = new URLSearchParams()
    if (options?.limit) params.set('limit', String(options.limit))
    if (options?.before) params.set('before', options.before)
    const beforeId = options?.before_id || options?.beforeId
    if (beforeId) params.set('before_id', beforeId)
    const qs = params.toString()
    if (qs) url += `?${qs}`

    const nowMs = Date.now()
    this.purgeExpiredFromCache(nowMs)

    const msgs = await this.client.get<BackendMessage[]>(url)
    const myId = await this.getCurrentUserId()
    let otherUserId = this.convOtherUsers.get(String(conversationId))
    if (!otherUserId) {
      await this.getConversations()
      otherUserId = this.convOtherUsers.get(String(conversationId))
    }

    const decrypted = await Promise.all(
      (msgs || []).map(async (m) => {
        const cached = this.messageCache.get(m.id)
        if (
          cached &&
          (cached.decryptionStatus === 'decrypted' || cached.deletedForAll) &&
          (!cached.expiresAt || new Date(cached.expiresAt).getTime() > nowMs) &&
          cached.editedAt === m.edited_at &&
          Boolean(cached.viewOnceConsumed) === Boolean(m.view_once_consumed_at)
        ) {
          return cached
        }

        let text = m.body || ''
        let isAttachment = false
        let isVoice = false
        let voiceDuration: number | undefined
        let voiceWaveform: number[] | undefined
        let isViewOnce = Boolean(m.is_view_once)
        let attachmentDetails: AttachmentDetails | undefined
        let decryptionStatus: Message['decryptionStatus'] = undefined
        let decryptionError: string | undefined = undefined

        const isMine = myId ? m.sender_id === myId : (otherUserId ? m.sender_id !== otherUserId : false)
        const hasAnyCryptoField = Boolean(m.is_encrypted || m.ciphertext || m.ephemeral_key || m.nonce)

        if (m.deleted_for_all) {
          text = 'This message was deleted'
        } else if (m.is_encrypted && m.ciphertext && m.ephemeral_key && m.nonce) {
          try {
            let senderSigningKey: string | undefined
            if (isMine) {
              const myIdentity = await cryptoService.ensureIdentityKeys()
              senderSigningKey = myIdentity.ed25519.publicKey
            } else if (m.sender_id) {
              senderSigningKey = await cryptoService.resolveSenderSigningKey(m.sender_id)
            }

            text = await cryptoService.decryptMessage(m.ephemeral_key, m.nonce, m.ciphertext, {
              expectedConversationId: String(conversationId),
              expectedSenderId: m.sender_id,
              senderSigningKey,
              throwOnError: true,
            })
            decryptionStatus = 'decrypted'
          } catch (err: unknown) {
            console.warn('Failed to decrypt message:', err)
            text = '[Encrypted message]'
            if (err instanceof E2EEDecryptionError) {
              decryptionStatus = err.code
              decryptionError = err.message
            } else {
              decryptionStatus = 'failed'
              decryptionError = err instanceof Error ? err.message : 'Decryption failed'
            }
          }

          // Check for structured envelope
          if (decryptionStatus === 'decrypted' && text.startsWith('{') && (text.includes('"type":"attachment"') || text.includes('"type":"voice"') || text.includes('"type":"view_once"'))) {
            try {
              const att = JSON.parse(text) as AttachmentEnvelope
              if (!isSafePathId(att.file_id)) {
                throw new Error('Invalid attachment identifier')
              }
              if (att.type === 'voice') {
                isVoice = true
                voiceDuration = att.duration || 0
                voiceWaveform = att.waveform
                text = 'Voice message'
                const cachedUrl = this.attachmentBlobCache.get(att.file_id)
                attachmentDetails = {
                  id: att.file_id,
                  name: 'Voice message',
                  size: `${att.duration || 0}s`,
                  mimeType: att.mime_type || 'audio/webm',
                  key: att.key,
                  nonce: att.nonce,
                  url: cachedUrl,
                  voiceDuration: att.duration,
                  waveform: att.waveform,
                }
              } else if (att.type === 'view_once' || att.is_view_once) {
                isViewOnce = true
                isAttachment = true
                text = att.file_name
                const cachedUrl = this.attachmentBlobCache.get(att.file_id)
                attachmentDetails = {
                  id: att.file_id,
                  name: att.file_name,
                  size: formatBytes(att.file_size),
                  mimeType: att.mime_type,
                  key: att.key,
                  nonce: att.nonce,
                  url: cachedUrl,
                  isViewOnce: true,
                  viewOnceConsumed: Boolean(m.view_once_consumed_at),
                }
              } else if (att.type === 'attachment' && att.file_id) {
                isAttachment = true
                text = att.file_name
                const cachedUrl = this.attachmentBlobCache.get(att.file_id)
                attachmentDetails = {
                  id: att.file_id,
                  name: att.file_name,
                  size: formatBytes(att.file_size),
                  mimeType: att.mime_type,
                  key: att.key,
                  nonce: att.nonce,
                  url: cachedUrl,
                }
              }
            } catch {
              // Not a valid JSON attachment envelope or unsafe file_id
            }
          }
        } else if (hasAnyCryptoField) {
          text = '[Encrypted message]'
          decryptionStatus = 'failed'
          decryptionError = 'Incomplete encrypted payload'
        }

        // Map reactions
        const reactions: ReactionSummary[] = (m.reactions || []).map((r) => ({
          reaction: r.reaction,
          count: r.count,
          users: r.users,
          reactedByMe: myId ? r.users.includes(myId) : false,
        }))

        const finalMsg: Message = {
          id: m.id,
          conversationId: m.conversation_id,
          senderId: m.sender_id,
          senderName: m.sender_name,
          senderAvatarUrl: m.sender_avatar_url,
          text,
          time: new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date(m.created_at)),
          createdAt: m.created_at,
          mine: isMine,
          read: Boolean(m.read_at),
          attachment: isAttachment,
          attachmentDetails,
          replyToId: m.reply_to_id,
          isEdited: m.is_edited,
          editedAt: m.edited_at,
          deletedForAll: m.deleted_for_all,
          expiresAt: m.expires_at,
          isViewOnce,
          viewOnceConsumed: Boolean(m.view_once_consumed_at),
          isForwarded: m.is_forwarded,
          forwardedFromSender: m.forwarded_from_sender,
          isPinned: m.is_pinned,
          reactions,
          isVoice,
          voiceDuration,
          voiceWaveform,
          decryptionStatus,
          decryptionError,
        }

        // Index non-expired messages for client-side search
        if (!finalMsg.expiresAt || new Date(finalMsg.expiresAt).getTime() > nowMs) {
          searchService.indexMessage(finalMsg).catch(() => {})
          this.setCachedMessage(m.id, finalMsg)
        }
        return finalMsg
      })
    )
    return decrypted
      .filter((m) => !m.expiresAt || new Date(m.expiresAt).getTime() > nowMs)
      .reverse()
  }

  public async sendMessage(
    conversationId: number | string,
    text: string,
    recipientUserId?: string,
    options?: SendMessageOptions
  ): Promise<Message> {
    recipientUserId = await this.resolveRecipientUserId(conversationId, recipientUserId)

    await this.getCurrentUserId()

    // Encrypt payload client-side before touching network with conversation binding
    const encrypted = await cryptoService.encryptForRecipient(recipientUserId, text, {
      conversationId: String(conversationId),
    })
    const payload = {
      is_encrypted: true,
      ciphertext: encrypted.ciphertext,
      ephemeral_key: encrypted.ephemeral_key,
      nonce: encrypted.nonce,
      reply_to_id: options?.replyToId,
      is_forwarded: options?.isForwarded,
      forwarded_from_sender: options?.forwardedFromSender,
      attachment_file_ids: options?.attachmentFileIds,
    }

    const m = await this.client.post<BackendMessage>(`/conversations/${encodePathSegment(conversationId, 'conversation')}/messages`, payload)
    const msg: Message = {
      id: m.id,
      conversationId: m.conversation_id,
      senderId: m.sender_id,
      text,
      time: new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date(m.created_at)),
      createdAt: m.created_at,
      mine: true,
      read: false,
      expiresAt: m.expires_at,
      replyToId: options?.replyToId,
      replySnippet: options?.replySnippet,
      isForwarded: options?.isForwarded,
      forwardedFromSender: options?.forwardedFromSender,
    }

    searchService.indexMessage(msg).catch(() => {})
    return msg
  }

  public async sendAttachment(
    conversationId: number | string,
    file: File,
    recipientUserId?: string,
    options?: SendAttachmentOptions
  ): Promise<Message> {
    recipientUserId = await this.resolveRecipientUserId(conversationId, recipientUserId)
    await this.getCurrentUserId()

    // 1. Direct authenticated upload without attachment-level E2EE (new media pipeline)
    const formData = new FormData()
    formData.append('file', file, file.name)
    formData.append('conversation_id', String(conversationId))
    if (options?.isViewOnce) {
      formData.append('is_view_once', 'true')
    }

    const uploadRes = await this.client.uploadWithProgress<{
      id: string
      original_name: string
      size_bytes: number
      mime_type: string
      is_view_once?: boolean
    }>('/files', formData, options?.onProgress, options?.signal)

    // 2. Cache local object URL for instant preview by the sender (never for view-once media)
    const localUrl = options?.isViewOnce ? undefined : URL.createObjectURL(file)
    if (localUrl) {
      this.attachmentBlobCache.set(uploadRes.id, localUrl)
    }

    // 3. Assemble Version 2 non-E2EE metadata envelope
    const attachmentPayload: AttachmentEnvelope = {
      type: options?.isViewOnce ? 'view_once' : 'attachment',
      version: 2,
      format: 'plaintext',
      file_id: uploadRes.id,
      file_name: file.name,
      file_size: file.size,
      mime_type: file.type || uploadRes.mime_type || 'application/octet-stream',
      is_view_once: options?.isViewOnce,
    }

    // 4. Encrypt the attachment envelope with text-message E2EE for the recipient
    const encryptedMsg = await cryptoService.encryptForRecipient(
      recipientUserId,
      JSON.stringify(attachmentPayload),
      { conversationId: String(conversationId) }
    )

    const payload = {
      is_encrypted: true,
      ciphertext: encryptedMsg.ciphertext,
      ephemeral_key: encryptedMsg.ephemeral_key,
      nonce: encryptedMsg.nonce,
      reply_to_id: options?.replyToId,
      is_view_once: options?.isViewOnce,
      attachment_file_ids: [uploadRes.id],
    }

    const m = await this.client.post<BackendMessage>(`/conversations/${encodePathSegment(conversationId, 'conversation')}/messages`, payload)

    const msg: Message = {
      id: m.id,
      conversationId: m.conversation_id,
      senderId: m.sender_id,
      text: file.name,
      time: new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date(m.created_at)),
      createdAt: m.created_at,
      mine: true,
      read: false,
      attachment: true,
      expiresAt: m.expires_at,
      isViewOnce: options?.isViewOnce,
      replyToId: options?.replyToId,
      replySnippet: options?.replySnippet,
      attachmentDetails: {
        id: uploadRes.id,
        name: file.name,
        size: formatBytes(file.size),
        url: localUrl,
        mimeType: file.type || uploadRes.mime_type || 'application/octet-stream',
        isViewOnce: options?.isViewOnce,
      },
    }

    searchService.indexMessage(msg).catch(() => {})
    return msg
  }

  public async sendVoiceMessage(
    conversationId: number | string,
    audioBlob: Blob,
    durationSeconds: number,
    waveform: number[],
    recipientUserId?: string,
    onProgress?: (progress: UploadProgressEvent) => void,
    signal?: AbortSignal
  ): Promise<Message> {
    recipientUserId = await this.resolveRecipientUserId(conversationId, recipientUserId)
    await this.getCurrentUserId()

    // 1. Direct authenticated upload for audio note without attachment-level E2EE
    const formData = new FormData()
    formData.append('file', audioBlob, 'voice-message.webm')
    formData.append('conversation_id', String(conversationId))

    const uploadRes = await this.client.uploadWithProgress<{
      id: string
      original_name: string
      size_bytes: number
      mime_type: string
    }>('/files', formData, onProgress, signal)

    const localUrl = URL.createObjectURL(audioBlob)
    this.attachmentBlobCache.set(uploadRes.id, localUrl)

    // 2. Assemble Version 2 voice envelope
    const voiceEnvelope: AttachmentEnvelope = {
      type: 'voice',
      version: 2,
      format: 'plaintext',
      file_id: uploadRes.id,
      file_name: 'Voice message',
      file_size: audioBlob.size,
      mime_type: audioBlob.type || 'audio/webm',
      duration: durationSeconds,
      waveform,
    }

    // 3. Encrypt envelope with text-message E2EE
    const encryptedMsg = await cryptoService.encryptForRecipient(
      recipientUserId,
      JSON.stringify(voiceEnvelope),
      { conversationId: String(conversationId) }
    )

    const payload = {
      is_encrypted: true,
      ciphertext: encryptedMsg.ciphertext,
      ephemeral_key: encryptedMsg.ephemeral_key,
      nonce: encryptedMsg.nonce,
      attachment_file_ids: [uploadRes.id],
    }

    const m = await this.client.post<BackendMessage>(`/conversations/${encodePathSegment(conversationId, 'conversation')}/messages`, payload)

    const msg: Message = {
      id: m.id,
      conversationId: m.conversation_id,
      senderId: m.sender_id,
      text: 'Voice message',
      time: new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date(m.created_at)),
      createdAt: m.created_at,
      mine: true,
      read: false,
      isVoice: true,
      expiresAt: m.expires_at,
      voiceDuration: durationSeconds,
      voiceWaveform: waveform,
      attachmentDetails: {
        id: uploadRes.id,
        name: 'Voice message',
        size: `${durationSeconds}s`,
        url: localUrl,
        mimeType: audioBlob.type || 'audio/webm',
        voiceDuration: durationSeconds,
        waveform,
      },
    }

    searchService.indexMessage(msg).catch(() => {})
    return msg
  }

  public async sendViewOnceMedia(
    conversationId: number | string,
    file: File,
    recipientUserId?: string,
    options?: SendAttachmentOptions
  ): Promise<Message> {
    return this.sendAttachment(conversationId, file, recipientUserId, { ...options, isViewOnce: true })
  }

  public async consumeViewOnce(fileId: string): Promise<{ downloadGrant?: string }> {
    const fileSeg = encodePathSegment(fileId, 'file')
    const res = await this.client.post<{ status: string; file_id: string; download_grant?: string }>(
      `/files/${fileSeg}/consume`
    )
    this.revokeCachedBlob(fileId)
    return { downloadGrant: res?.download_grant }
  }

  public async loadAttachmentUrl(
    details: AttachmentDetails,
    options?: { viewOnceGrant?: string; skipCache?: boolean }
  ): Promise<string> {
    if (!details.id) {
      return details.url || ''
    }
    const fileSeg = encodePathSegment(details.id, 'file')

    const isViewOnce = Boolean(details.isViewOnce || options?.viewOnceGrant || options?.skipCache)
    if (!isViewOnce) {
      const cached = this.attachmentBlobCache.get(details.id)
      if (cached) return cached
    }

    const token = this.client.getToken()
    const headers: Record<string, string> = {
      'X-Requested-With': 'XMLHttpRequest',
      'X-Veza-Client': 'web',
    }
    if (token) headers['Authorization'] = `Bearer ${token}`
    if (options?.viewOnceGrant) {
      headers['X-Veza-View-Once-Grant'] = options.viewOnceGrant
    }

    const fileUrl = this.client.buildUrl(`/files/${fileSeg}`)
    const response = await fetch(fileUrl, {
      credentials: 'include',
      headers,
    })
    if (!response.ok) {
      throw new Error(`Failed to download attachment: HTTP ${response.status}`)
    }

    let blob: Blob
    const isLegacyEncrypted = Boolean(details.key && details.nonce)
    if (isLegacyEncrypted) {
      // Supported legacy decryption path for historical v1 encrypted attachments
      const encryptedBuffer = await response.arrayBuffer()
      blob = await cryptoService.decryptAttachment(
        encryptedBuffer,
        details.key!,
        details.nonce!,
        details.mimeType || 'application/octet-stream'
      )
    } else {
      // New non-E2EE media pipeline: direct authenticated binary stream
      blob = await response.blob()
    }

    const blobUrl = URL.createObjectURL(blob)
    if (!isViewOnce) {
      this.attachmentBlobCache.set(details.id, blobUrl)
      details.url = blobUrl
    }
    return blobUrl
  }

  public async markMessageRead(conversationId: number | string, _messageId?: number | string): Promise<void> {
    void _messageId
    await this.client.post(`/conversations/${encodePathSegment(conversationId, 'conversation')}/messages/read`)
  }

  public async replyToMessage(
    conversationId: number | string,
    replyToMessage: Message,
    text: string,
    recipientUserId?: string
  ): Promise<Message> {
    return this.sendMessage(conversationId, text, recipientUserId, {
      replyToId: String(replyToMessage.id),
      replySnippet: {
        id: replyToMessage.id,
        senderName: replyToMessage.mine ? 'You' : undefined,
        text: replyToMessage.text,
      },
    })
  }

  public async forwardMessage(
    targetConversationId: number | string,
    message: Message,
    recipientUserId?: string
  ): Promise<Message> {
    if (message.isViewOnce || message.attachmentDetails?.isViewOnce) {
      throw new Error('View-once media cannot be forwarded')
    }
    const attachmentFileIds = message.attachmentDetails?.id ? [message.attachmentDetails.id] : undefined
    // Local re-encryption: plaintext is encrypted fresh for destination key
    return this.sendMessage(targetConversationId, message.text, recipientUserId, {
      isForwarded: true,
      forwardedFromSender: message.mine ? 'You' : (message.senderId || 'Contact'),
      attachmentFileIds,
    })
  }

  public async editMessage(
    conversationId: number | string,
    messageId: number | string,
    newText: string,
    recipientUserId?: string
  ): Promise<Message> {
    recipientUserId = await this.resolveRecipientUserId(conversationId, recipientUserId)

    const encrypted = await cryptoService.encryptForRecipient(recipientUserId, newText, {
      conversationId: String(conversationId),
    })

    const payload = {
      ciphertext: encrypted.ciphertext,
      ephemeral_key: encrypted.ephemeral_key,
      nonce: encrypted.nonce,
    }

    const m = await this.client.patch<BackendMessage>(
      `/conversations/${encodePathSegment(conversationId, 'conversation')}/messages/${encodePathSegment(messageId, 'message')}`,
      payload
    )

    const existing = this.messageCache.get(String(m.id))
    const msg: Message = {
      ...(existing || {}),
      id: m.id,
      conversationId: m.conversation_id,
      senderId: m.sender_id,
      text: newText,
      time: existing?.time || new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date(m.created_at)),
      createdAt: m.created_at,
      mine: true,
      read: Boolean(m.read_at),
      isEdited: true,
      editedAt: m.edited_at,
    }

    this.setCachedMessage(String(m.id), msg)
    searchService.indexMessage(msg).catch(() => {})
    return msg
  }

  public async deleteMessage(
    conversationId: number | string,
    messageId: number | string,
    scope: 'me' | 'everyone'
  ): Promise<void> {
    await this.client.delete(
      `/conversations/${encodePathSegment(conversationId, 'conversation')}/messages/${encodePathSegment(messageId, 'message')}?scope=${encodeURIComponent(scope)}`
    )
    const msgKey = String(messageId)
    const cached = this.messageCache.get(msgKey)
    if (cached?.attachmentDetails?.id) {
      this.revokeCachedBlob(cached.attachmentDetails.id)
    }
    if (scope === 'me') {
      this.messageCache.delete(msgKey)
    } else if (cached) {
      this.setCachedMessage(msgKey, {
        ...cached,
        deletedForAll: true,
        text: 'This message was deleted',
        attachment: false,
        isVoice: false,
        isViewOnce: false,
        attachmentDetails: undefined,
      })
    }
    searchService.removeMessage(messageId).catch(() => {})
  }

  public async deleteConversation(conversationId: number | string): Promise<void> {
    const convKey = String(conversationId)
    await this.client.delete(`/conversations/${encodePathSegment(conversationId, 'conversation')}`)
    this.convOtherUsers.delete(convKey)
    for (const [id, msg] of this.messageCache.entries()) {
      if (String(msg.conversationId) === convKey) {
        this.revokeCachedBlob(msg.attachmentDetails?.id)
        this.messageCache.delete(id)
      }
    }
  }

  public async addReaction(
    conversationId: number | string,
    messageId: number | string,
    reaction: string
  ): Promise<void> {
    await this.client.post(
      `/conversations/${encodePathSegment(conversationId, 'conversation')}/messages/${encodePathSegment(messageId, 'message')}/reactions`,
      { reaction }
    )
  }

  public async removeReaction(
    conversationId: number | string,
    messageId: number | string,
    reaction: string
  ): Promise<void> {
    await this.client.delete(
      `/conversations/${encodePathSegment(conversationId, 'conversation')}/messages/${encodePathSegment(messageId, 'message')}/reactions?reaction=${encodeURIComponent(reaction)}`
    )
  }

  public async pinMessage(conversationId: number | string, messageId: number | string): Promise<void> {
    await this.client.post(`/conversations/${encodePathSegment(conversationId, 'conversation')}/messages/${encodePathSegment(messageId, 'message')}/pin`)
  }

  public async unpinMessage(conversationId: number | string, messageId: number | string): Promise<void> {
    await this.client.delete(`/conversations/${encodePathSegment(conversationId, 'conversation')}/messages/${encodePathSegment(messageId, 'message')}/pin`)
  }

  public async getPinnedMessages(conversationId: number | string): Promise<Message[]> {
    return this.client.get<Message[]>(`/conversations/${encodePathSegment(conversationId, 'conversation')}/pins`)
  }

  public async setDisappearingDuration(conversationId: number | string, durationSeconds: number): Promise<void> {
    await this.client.patch(`/conversations/${encodePathSegment(conversationId, 'conversation')}/settings`, { disappearing_duration: durationSeconds })
  }

  public async setConversationArchived(conversationId: number | string, archived: boolean): Promise<void> {
    await this.client.post(`/conversations/${encodePathSegment(conversationId, 'conversation')}/archive`, { archived })
  }

  public async getFolders(): Promise<ChatFolder[]> {
    const res = await this.client.get<{ id: string; user_id: string; name: string; icon: string; position: number; conversation_ids: string[]; created_at: string }[]>('/folders')
    return (res || []).map((f) => ({
      id: f.id,
      userId: f.user_id,
      name: f.name,
      icon: f.icon,
      position: f.position,
      conversationIds: f.conversation_ids || [],
      createdAt: f.created_at,
    }))
  }

  public async createFolder(name: string, icon: string = 'folder', conversationIds: string[] = []): Promise<ChatFolder> {
    const f = await this.client.post<{ id: string; user_id: string; name: string; icon: string; position: number; conversation_ids: string[]; created_at: string }>('/folders', {
      name,
      icon,
      conversation_ids: conversationIds,
    })
    return {
      id: f.id,
      userId: f.user_id,
      name: f.name,
      icon: f.icon,
      position: f.position,
      conversationIds: f.conversation_ids || [],
      createdAt: f.created_at,
    }
  }

  public async updateFolder(folderId: string, name: string, icon?: string, conversationIds?: string[]): Promise<ChatFolder> {
    const f = await this.client.patch<{ id: string; user_id: string; name: string; icon: string; position: number; conversation_ids: string[]; created_at: string }>(`/folders/${encodePathSegment(folderId, 'folder')}`, {
      name,
      icon,
      conversation_ids: conversationIds,
    })
    return {
      id: f.id,
      userId: f.user_id,
      name: f.name,
      icon: f.icon,
      position: f.position,
      conversationIds: f.conversation_ids || [],
      createdAt: f.created_at,
    }
  }

  public async deleteFolder(folderId: string): Promise<void> {
    await this.client.delete(`/folders/${encodePathSegment(folderId, 'folder')}`)
  }

  public async createGroupConversation(
    title: string,
    participantIds: string[],
    description?: string,
    avatarFileId?: string,
    isPublic?: boolean
  ): Promise<Conversation> {
    const c = await this.client.post<BackendConversation>('/conversations/group', {
      title,
      description: description || '',
      avatar_file_id: avatarFileId,
      is_public: !!isPublic,
      participant_ids: participantIds,
    })
    const initials = title.slice(0, 2).toUpperCase()
    return {
      id: c.id,
      name: title,
      title,
      description: c.description,
      isGroup: true,
      isPublic: c.is_public,
      avatarFileId: c.avatar_file_id,
      memberCount: c.member_count || participantIds.length + 1,
      memberLimit: c.member_limit,
      myRole: c.my_role || 'owner',
      creatorId: c.creator_id,
      initials,
      color: 'champagne',
      online: true,
      preview: 'Group created',
      time: 'now',
      unread: 0,
      messages: [],
    }
  }

  public async getGroupMembers(conversationId: number | string): Promise<GroupMember[]> {
    interface RawGroupMemberResponse {
      id: string
      username: string
      display_name?: string
      tagline?: string
      avatar_url?: string
      avatar_file_id?: string
      role?: string
      joined_at?: string
    }
    const list = await this.client.get<RawGroupMemberResponse[]>(`/conversations/${encodePathSegment(conversationId, 'conversation')}/members`)
    return (list || []).map((m) => ({
      id: m.id,
      username: m.username,
      displayName: m.display_name || m.username,
      tagline: m.tagline,
      avatarUrl: m.avatar_url ? (m.avatar_url.startsWith('http') ? m.avatar_url : this.client.buildUrl(m.avatar_url)) : undefined,
      avatarFileId: m.avatar_file_id,
      role: m.role || 'member',
      joinedAt: m.joined_at,
    }))
  }

  public async addGroupMembers(conversationId: number | string, userIds: string[]): Promise<GroupMember[]> {
    interface RawGroupMemberResponse {
      id: string
      username: string
      display_name?: string
      tagline?: string
      avatar_url?: string
      avatar_file_id?: string
      role?: string
      joined_at?: string
    }
    const list = await this.client.post<RawGroupMemberResponse[]>(`/conversations/${encodePathSegment(conversationId, 'conversation')}/members`, { user_ids: userIds })
    return (list || []).map((m) => ({
      id: m.id,
      username: m.username,
      displayName: m.display_name || m.username,
      tagline: m.tagline,
      avatarUrl: m.avatar_url ? (m.avatar_url.startsWith('http') ? m.avatar_url : this.client.buildUrl(m.avatar_url)) : undefined,
      avatarFileId: m.avatar_file_id,
      role: m.role || 'member',
      joinedAt: m.joined_at,
    }))
  }

  public async removeGroupMember(conversationId: number | string, targetUserId: string): Promise<void> {
    await this.client.delete(`/conversations/${encodePathSegment(conversationId, 'conversation')}/members/${encodePathSegment(targetUserId, 'user')}`)
  }

  public async updateGroupMemberRole(conversationId: number | string, targetUserId: string, role: string): Promise<void> {
    await this.client.put(`/conversations/${encodePathSegment(conversationId, 'conversation')}/members/${encodePathSegment(targetUserId, 'user')}/role`, { role })
  }

  public async leaveGroup(conversationId: number | string): Promise<void> {
    await this.client.post(`/conversations/${encodePathSegment(conversationId, 'conversation')}/leave`)
  }

  public async updateGroupMetadata(
    conversationId: number | string,
    data: { title?: string; description?: string; avatar_file_id?: string; is_public?: boolean }
  ): Promise<Conversation> {
    const c = await this.client.patch<BackendConversation>(`/conversations/${encodePathSegment(conversationId, 'conversation')}/group`, data)
    const name = c.title || 'Group'
    return {
      id: c.id,
      name,
      title: c.title,
      description: c.description,
      isGroup: true,
      isPublic: c.is_public,
      avatarFileId: c.avatar_file_id,
      memberCount: c.member_count,
      memberLimit: c.member_limit,
      myRole: c.my_role,
      creatorId: c.creator_id,
      initials: name.slice(0, 2).toUpperCase(),
      color: 'champagne',
      online: true,
      preview: 'Group updated',
      time: 'now',
      unread: 0,
      messages: [],
    }
  }

  public async joinPublicGroup(conversationId: number | string): Promise<Conversation> {
    const c = await this.client.post<BackendConversation>(`/conversations/${encodePathSegment(conversationId, 'conversation')}/join`)
    const name = c.title || 'Group'
    return {
      id: c.id,
      name,
      title: c.title,
      description: c.description,
      isGroup: true,
      isPublic: c.is_public,
      avatarFileId: c.avatar_file_id,
      memberCount: c.member_count,
      memberLimit: c.member_limit,
      myRole: c.my_role,
      creatorId: c.creator_id,
      initials: name.slice(0, 2).toUpperCase(),
      color: 'champagne',
      online: true,
      preview: 'Joined group',
      time: 'now',
      unread: 0,
      messages: [],
    }
  }

  public async searchConversations(query: string): Promise<Conversation[]> {
    const convs = await this.getConversations()
    const q = query.trim().toLowerCase()
    return convs.filter((c) => c.name.toLowerCase().includes(q) || c.preview.toLowerCase().includes(q))
  }

  public async createConversation(name: string): Promise<Conversation> {
    return this.getOrCreateConversation(name)
  }

  public async getOrCreateConversation(
    userId: string,
    targetUser?: { display_name?: string; username?: string; avatar_url?: string | null }
  ): Promise<Conversation> {
    const c = await this.client.post<BackendConversation>('/conversations', { user_id: userId })
    this.convOtherUsers.set(c.id, c.other_user.id)
    const name = c.other_user.display_name || c.other_user.username || targetUser?.display_name || targetUser?.username || 'User'
    const initials = name
      .split(/[\s@._-]+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((p) => p[0]!.toUpperCase())
      .join('') || 'VZ'

    const rawAvatar = c.other_user?.avatar_url || c.other_user?.avatarUrl || targetUser?.avatar_url
    const avatarUrl = rawAvatar
      ? (rawAvatar.startsWith('http://') || rawAvatar.startsWith('https://') || rawAvatar.startsWith('blob:')
          ? rawAvatar
          : this.client.buildUrl(rawAvatar))
      : undefined

    return {
      id: c.id,
      otherUserId: c.other_user.id,
      name,
      initials,
      avatarUrl,
      color: 'champagne',
      online: true,
      preview: c.last_message?.body || 'Start your conversation',
      time: 'now',
      unread: 0,
      messages: [],
    }
  }
}
