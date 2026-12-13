/**
 * VEZA Application Shell
 *
 * Connects feature views to service abstractions (ready for Go backend).
 * Centralizes routing and state coordination with zero business logic in presentational components.
 */

import { useState, useEffect, useLayoutEffect, useRef, lazy, Suspense } from 'react'
import { RibbonWave } from '../components/layout/RibbonWave'
import { NavigationRail, type NavRoute } from '../components/layout/NavigationRail'
import { MobileBottomNav } from '../components/layout/MobileBottomNav'
import { ConversationSidebar } from '../features/messaging/ConversationSidebar'
import { ChatHeader } from '../features/messaging/ChatHeader'
import { MessageList } from '../features/messaging/MessageBubble'
import { MessageComposer } from '../features/messaging/MessageComposer'
import { ChatDetailsPanel } from '../features/messaging/ChatDetailsPanel'
import { DayMarker, EncryptionNotice, EmptyChat, WelcomeToVeza } from '../features/messaging/EmptyChat'
import { AuthView } from '../features/auth/AuthView'
import { Toast } from '../components/ui/Toast'
import { MediaViewer, type MediaItem } from '../components/ui/MediaViewer'
import { FirstVisitLoader } from '../components/ui/FirstVisitLoader'
import {
  authService,
  messagingService,
  profileService,
  settingsService,
  realtimeService,
  isMockMode,
} from '../services/serviceRegistry'
import { searchService } from '../services/search/searchService'
import { apiClient } from '../services/api/apiClient'
import { cryptoService, E2EEDecryptionError } from '../services/crypto/cryptoService'
import { tofuPinStore } from '../services/crypto/tofuPinStore'
import { IdentityRecoveryModal } from '../features/crypto/IdentityRecoveryModal'
import { KeyChangeWarningBanner } from '../features/crypto/KeyChangeWarningBanner'
import { VerifySafetyNumberModal } from '../features/crypto/VerifySafetyNumberModal'
import type { UserProfile } from '../services/users/usersService'
import type { Conversation, Theme, Message, User, UserSettings, ReactionSummary, AttachmentDetails } from '../types/models'
import type {
  ReactionEventPayload,
  PinnedEventPayload,
  ViewOnceConsumedPayload,
  GroupMemberAddedPayload,
  GroupMemberRemovedPayload,
  GroupMemberLeftPayload,
  GroupMemberJoinedPayload,
  GroupRoleUpdatedPayload,
  GroupUpdatedPayload,
  ConversationDeletedPayload,
} from '../types/events'
import type { UploadProgressState } from '../utils/uploadTracker'
import '../styles/styles.css'

import { ForwardModal } from '../features/messaging/ForwardModal'

const SettingsView = lazy(() => import('../features/settings/SettingsView'))
const ProfileView = lazy(() => import('../features/profile/ProfileView'))
const TrustCenterView = lazy(() => import('../features/trust/TrustCenterView'))
const DiscoverView = lazy(() => import('../features/discover/DiscoverView').then((m) => ({ default: m.DiscoverView })))
import { GroupSettingsModal } from '../features/messaging/GroupSettingsModal'

export type AppRoute = 'chats' | 'discover' | 'settings' | 'profile' | 'auth' | 'trust'

const emptyUser: User = {
  id: '',
  displayName: '',
  username: '',
  tagline: '',
  avatarUrl: undefined,
  presence: { online: false },
}

interface IncomingRealtimeMessage {
  id: string | number
  conversationId?: string | number
  conversation_id?: string | number
  senderId?: string
  sender_id?: string
  sender_name?: string
  senderName?: string
  sender_username?: string
  sender_avatar_url?: string
  senderAvatarUrl?: string
  text?: string
  body?: string
  mine?: boolean
  read?: boolean
  read_at?: string
  created_at?: string
  time?: string
  is_encrypted?: boolean
  ciphertext?: string
  ephemeral_key?: string
  nonce?: string
  is_view_once?: boolean
  view_once_consumed_at?: string | null
  expires_at?: string
  expiresAt?: string
}

export function App() {
  const [isFirstVisitPending, setIsFirstVisitPending] = useState(() => {
    if (typeof window === 'undefined') return false
    const params = new URLSearchParams(window.location.search)
    if (params.has('skip_loader') || params.has('mock') || params.get('route') === 'auth') {
      return false
    }
    return !localStorage.getItem('veza_first_visit_completed')
  })
  const [user, setUser] = useState<User>(emptyUser)
  const [conversations, setConversations] = useState<Conversation[]>([])
  const [activeId, setActiveId] = useState<number | string>('')
  const [route, setRoute] = useState<AppRoute>(() => {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search)
      const r = params.get('route')
      if (r === 'auth') return 'auth'
      const hasAuthHint = Boolean(
        params.has('mock') ||
        isMockMode ||
        localStorage.getItem('veza_user_id')
      )
      if (hasAuthHint && (r === 'settings' || r === 'chats' || r === 'profile' || r === 'trust' || r === 'discover')) return r as AppRoute
      if (hasAuthHint && r === 'messages') return 'chats'
      if (!hasAuthHint) return 'auth'
      return 'chats'
    }
    return 'auth'
  })
  const [mobileChatOpen, setMobileChatOpen] = useState(() => {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search)
      return Boolean(params.get('chat'))
    }
    return false
  })
  const [settingsSection, setSettingsSection] = useState<string>(() => {
    if (typeof window !== 'undefined') {
      const p = new URLSearchParams(window.location.search).get('section')
      if (p) return p
      if (window.innerWidth < 768) return 'overview'
    }
    return 'overview'
  })
  const [detailsPanelOpen, setDetailsPanelOpen] = useState(() => {
    if (typeof window !== 'undefined') {
      const p = new URLSearchParams(window.location.search)
      if (p.has('details')) return p.get('details') === '1' || p.get('details') === 'true'
      return window.innerWidth >= 1200
    }
    return false
  })
  const [searchQuery, setSearchQuery] = useState('')
  const [filterUnread, setFilterUnread] = useState(false)
  const [draft, setDraft] = useState('')
  const [settings, setSettings] = useState<UserSettings>({
    theme: 'dark',
    accentColor: 'champagne',
    chatBackground: 'default',
    messageStyle: 'rounded',
    fontSize: 'medium',
    chatWidth: 'medium',
    chatAnimations: true,
    compactSpacing: false,
    presenceVisible: true,
    readReceipts: true,
    typingIndicator: true,
    autoPlayMedia: true,
    linkPreview: true,
    language: 'English',
  })
  const [notice, setNotice] = useState('')
  const [isTyping, setIsTyping] = useState(false)
  const [activeMediaPreview, setActiveMediaPreview] = useState<MediaItem | null>(null)
  const [identityRecoveryNeeded, setIdentityRecoveryNeeded] = useState(() => {
    if (typeof window !== 'undefined') {
      return new URLSearchParams(window.location.search).has('recovery')
    }
    return false
  })
  const [contactKeyChanged, setContactKeyChanged] = useState(false)
  const [verifySafetyModalOpen, setVerifySafetyModalOpen] = useState(() => {
    if (typeof window !== 'undefined') {
      return new URLSearchParams(window.location.search).has('safety_number')
    }
    return false
  })
  const [replyingTo, setReplyingTo] = useState<Message | null>(null)
  const [editingMessage, setEditingMessage] = useState<Message | null>(null)
  const [forwardModalOpen, setForwardModalOpen] = useState(() => {
    if (typeof window !== 'undefined') {
      return new URLSearchParams(window.location.search).has('forward')
    }
    return false
  })
  const [forwardTargetMessage, setForwardTargetMessage] = useState<Message | null>(null)
  const [groupSettingsOpen, setGroupSettingsOpen] = useState(() => {
    if (typeof window !== 'undefined') {
      return new URLSearchParams(window.location.search).has('group_settings')
    }
    return false
  })
  const [uploadProgress, setUploadProgress] = useState<UploadProgressState | null>(null)
  const activeUploadAbortRef = useRef<AbortController | null>(null)
  const activeRetryUploadRef = useRef<(() => void) | null>(null)

  const chatScrollRef = useRef<HTMLDivElement>(null)
  const typingTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const activeIdRef = useRef(activeId)
  useEffect(() => {
    activeIdRef.current = activeId
  }, [activeId])

  const conversationsRef = useRef(conversations)
  useEffect(() => {
    conversationsRef.current = conversations
  }, [conversations])

  // Chat history pagination state & refs
  const [isLoadingOlder, setIsLoadingOlder] = useState(false)
  const [loadOlderError, setLoadOlderError] = useState<string | null>(null)
  const [hasReachedEnd, setHasReachedEnd] = useState(false)

  const isLoadingOlderRef = useRef(false)
  const loadOlderErrorRef = useRef<string | null>(null)
  const hasMoreMapRef = useRef<Map<string, boolean>>(new Map())
  const isPrependingRef = useRef(false)
  const scrollAdjustRef = useRef<{
    convId: string
    prevScrollHeight: number
    prevScrollTop: number
    anchorId?: string
    anchorOffset?: number
  } | null>(null)
  const initialLoadCompletedRef = useRef<Set<string>>(new Set())

  // Reset pagination indicators when switching conversations
  useEffect(() => {
    if (!activeId) return
    const convIdStr = String(activeId)
    setIsLoadingOlder(false)
    loadOlderErrorRef.current = null
    setLoadOlderError(null)
    const hasMore = hasMoreMapRef.current.get(convIdStr)
    setHasReachedEnd(hasMore === false)
  }, [activeId])

  // Fetch messages and pinned messages whenever activeId changes (parallel fetch)
  useEffect(() => {
    if (!activeId) return
    let active = true
    const currentConvId = String(activeId)

    Promise.all([
      messagingService.getMessages(activeId, { limit: 50 }).catch((err) => {
        console.warn('Failed to load conversation messages:', err)
        return null
      }),
      messagingService.getPinnedMessages(activeId).catch(() => []),
    ]).then(([msgs, pins]) => {
      if (!active || msgs === null) return

      const hasMore = msgs.length >= 50
      hasMoreMapRef.current.set(currentConvId, hasMore)
      if (activeIdRef.current === currentConvId) {
        setHasReachedEnd(!hasMore)
      }

      setConversations((prev) =>
        prev.map((c) =>
          String(c.id) === currentConvId
            ? { ...c, messages: msgs, pinnedMessages: pins || [] }
            : c
        )
      )

      setTimeout(() => {
        if (active) {
          initialLoadCompletedRef.current.add(currentConvId)
        }
      }, 100)
    })

    return () => {
      active = false
    }
  }, [activeId])

  // Initialize data from services
  const refreshAppData = async () => {
    try {
      const loadedUser = await profileService.getProfile()
      setUser(loadedUser)
      apiClient.setCurrentUser(loadedUser.id)
      cryptoService.setCurrentUserId(loadedUser.id)
      if ('setCurrentUserId' in messagingService && typeof (messagingService as { setCurrentUserId?: (id: string) => void }).setCurrentUserId === 'function') {
        (messagingService as { setCurrentUserId: (id: string) => void }).setCurrentUserId(loadedUser.id)
      }
      if (!isMockMode) {
        await cryptoService.ensureIdentityKeys()
        await cryptoService.publishPrekeyBundle().catch((e) => console.warn('Prekey publish warning:', e))
      }
      const [loadedConvs, loadedSettings] = await Promise.all([
        messagingService.getConversations(),
        settingsService.getSettings(),
      ])
      setConversations(loadedConvs)
      setSettings(loadedSettings)
      const params = new URLSearchParams(window.location.search)
      const chatParam = params.get('chat')
      if (chatParam) {
        setActiveId(chatParam)
        setMobileChatOpen(true)
      } else if (!params.has('empty') && loadedConvs.length > 0) {
        setActiveId(loadedConvs[0].id)
      }
    } catch (err) {
      if (!isMockMode) {
        setUser(emptyUser)
        setConversations([])
        setRoute('auth')
      }
      console.error('Service initialization error:', err)
    }
  }

  useEffect(() => {
    let active = true
    const init = async () => {
      try {
        if (!isMockMode) {
          try {
            const initialUser = await profileService.getProfile()
            if (active) {
              setUser(initialUser)
              apiClient.setCurrentUser(initialUser.id)
              cryptoService.setCurrentUserId(initialUser.id)
            }
          } catch (profileErr) {
            console.warn('Initial profile load notice:', profileErr)
            if (active) {
              setUser(emptyUser)
              setConversations([])
              setRoute('auth')
            }
            return
          }

          const inSync = await cryptoService.isIdentityInSync()
          if (!inSync) {
            if (active) setIdentityRecoveryNeeded(true)
            return
          }
        }
        await cryptoService.ensureIdentityKeys()
        if (!isMockMode) {
          try {
            await cryptoService.publishPrekeyBundle()
          } catch (prekeyErr: unknown) {
            console.warn('Prekey publish notice:', prekeyErr)
            const errObj = prekeyErr as { status?: number; message?: string }
            if (errObj?.status === 409 || errObj?.message?.includes('cannot overwrite')) {
              if (active) setIdentityRecoveryNeeded(true)
              return
            }
          }
        }
        const loadedUser = await profileService.getProfile()
        if (!active) return
        setUser(loadedUser)
        cryptoService.setCurrentUserId(loadedUser.id)
        if ('setCurrentUserId' in messagingService && typeof (messagingService as { setCurrentUserId?: (id: string) => void }).setCurrentUserId === 'function') {
          (messagingService as { setCurrentUserId: (id: string) => void }).setCurrentUserId(loadedUser.id)
        }
        if (!isMockMode) {
          await cryptoService.ensureIdentityKeys()
          await cryptoService.publishPrekeyBundle().catch((e) => console.warn('Prekey publish warning:', e))
        }
        const [loadedConvs, loadedSettings] = await Promise.all([
          messagingService.getConversations(),
          settingsService.getSettings(),
        ])
        setConversations(loadedConvs)
        setSettings(loadedSettings)
        const params = new URLSearchParams(window.location.search)
        const chatParam = params.get('chat')
        if (chatParam) {
          setActiveId(chatParam)
          setMobileChatOpen(true)
        } else if (!params.has('empty') && loadedConvs.length > 0) {
          setActiveId(loadedConvs[0].id)
        }
      } catch (err) {
        if (!isMockMode && active) {
          setUser(emptyUser)
          setConversations([])
          setRoute('auth')
        }
        console.error('Service initialization error:', err)
      }
    }
    init()
    return () => {
      active = false
    }
  }, [])

  // Preload secondary views during browser idle time for instant transitions
  useEffect(() => {
    const timer = setTimeout(() => {
      import('../features/settings/SettingsView').catch(() => {})
      import('../features/profile/ProfileView').catch(() => {})
    }, 1500)
    return () => clearTimeout(timer)
  }, [])

  // Synchronize local search index context with active authenticated account
  useEffect(() => {
    if (user?.id) {
      searchService.setCurrentUserId(user.id)
    } else {
      searchService.clearUserContext()
    }
  }, [user?.id])

  // Listen for real-time messages and events via WebSocket
  useEffect(() => {
    if (!user.id) {
      return
    }
    realtimeService.connect()

    const unsubCreated = realtimeService.on<IncomingRealtimeMessage>('message.created', async (incomingRaw: IncomingRealtimeMessage) => {
      let text = incomingRaw.text || incomingRaw.body || ''
      const convId = incomingRaw.conversationId || incomingRaw.conversation_id
      const senderId = incomingRaw.senderId || incomingRaw.sender_id
      const isMine = senderId ? senderId === user.id : Boolean(incomingRaw.mine)
      const timeStr = incomingRaw.time || (incomingRaw.created_at ? new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date(incomingRaw.created_at)) : 'now')

      let isAttachment = false
      let isVoice = false
      let voiceDuration: number | undefined
      let voiceWaveform: number[] | undefined
      let isViewOnce = Boolean(incomingRaw.is_view_once)
      let attachmentDetails: AttachmentDetails | undefined
      let decryptionStatus: Message['decryptionStatus'] = undefined
      let decryptionError: string | undefined = undefined

      if (incomingRaw.is_encrypted && incomingRaw.ciphertext && incomingRaw.ephemeral_key && incomingRaw.nonce) {
        try {
          let senderSigningKey: string | undefined
          if (isMine) {
            const myIdentity = await cryptoService.ensureIdentityKeys()
            senderSigningKey = myIdentity.ed25519.publicKey
          } else if (senderId) {
            senderSigningKey = await cryptoService.resolveSenderSigningKey(senderId)
          }

          text = await cryptoService.decryptMessage(
            incomingRaw.ephemeral_key,
            incomingRaw.nonce,
            incomingRaw.ciphertext,
            {
              expectedConversationId: convId ? String(convId) : undefined,
              expectedSenderId: senderId,
              senderSigningKey,
              throwOnError: true,
            }
          )
          decryptionStatus = 'decrypted'
        } catch (err: unknown) {
          console.warn('Realtime message decryption failed:', err)
          text = '[Encrypted message]'
          if (err instanceof E2EEDecryptionError) {
            decryptionStatus = err.code
            decryptionError = err.message
          } else {
            decryptionStatus = 'failed'
            decryptionError = err instanceof Error ? err.message : 'Decryption failed'
          }
        }

        // Parse structured payload for voice / attachment / view_once
        if (decryptionStatus === 'decrypted' && text.startsWith('{') && (text.includes('"type":"attachment"') || text.includes('"type":"voice"') || text.includes('"type":"view_once"'))) {
          try {
            const att = JSON.parse(text)
            const hasSafeFileId = typeof att.file_id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(att.file_id)
            if (!hasSafeFileId) {
              throw new Error('Invalid attachment identifier')
            }
            if (att.type === 'voice') {
              isVoice = true
              voiceDuration = att.duration || 0
              voiceWaveform = att.waveform
              text = 'Voice message'
              attachmentDetails = {
                id: att.file_id,
                name: 'Voice message',
                size: `${att.duration || 0}s`,
                mimeType: att.mime_type || 'audio/webm',
                key: att.key,
                nonce: att.nonce,
                voiceDuration: att.duration,
                waveform: att.waveform,
              }
            } else if (att.type === 'view_once' || att.is_view_once) {
              isViewOnce = true
              isAttachment = true
              text = att.file_name || 'View Once Media'
              attachmentDetails = {
                id: att.file_id,
                name: att.file_name || 'View Once Media',
                size: `${Math.round((att.file_size || 0) / 1024)} KB`,
                mimeType: att.mime_type,
                key: att.key,
                nonce: att.nonce,
                isViewOnce: true,
              }
            } else if (att.type === 'attachment' && att.file_id) {
              isAttachment = true
              text = att.file_name || 'Attachment'
              attachmentDetails = {
                id: att.file_id,
                name: att.file_name || 'Attachment',
                size: `${Math.round((att.file_size || 0) / 1024)} KB`,
                mimeType: att.mime_type,
                key: att.key,
                nonce: att.nonce,
              }
            }
          } catch {
            // ignore
          }
        }
      } else if (incomingRaw.is_encrypted || incomingRaw.ciphertext || incomingRaw.ephemeral_key || incomingRaw.nonce) {
        text = '[Encrypted message]'
        decryptionStatus = 'failed'
        decryptionError = 'Incomplete encrypted payload'
      }

      const incoming: Message = {
        id: incomingRaw.id,
        conversationId: convId,
        senderId: incomingRaw.senderId || incomingRaw.sender_id,
        senderName: incomingRaw.sender_name || incomingRaw.senderName,
        senderAvatarUrl: incomingRaw.sender_avatar_url || incomingRaw.senderAvatarUrl,
        text,
        time: timeStr,
        createdAt: incomingRaw.created_at || new Date().toISOString(),
        mine: isMine,
        read: Boolean(incomingRaw.read_at || incomingRaw.read),
        attachment: isAttachment,
        attachmentDetails,
        isVoice,
        voiceDuration,
        voiceWaveform,
        isViewOnce,
        viewOnceConsumed: Boolean(incomingRaw.view_once_consumed_at),
        expiresAt: incomingRaw.expires_at || incomingRaw.expiresAt,
        decryptionStatus,
        decryptionError,
      }

      const hasConv = conversationsRef.current.some((c) => String(c.id) === String(convId))
      if (hasConv) {
        setConversations((prev) =>
          prev.map((c) => {
            if (String(c.id) === String(convId)) {
              const alreadyExists = c.messages.some((m) => String(m.id) === String(incoming.id))
              if (alreadyExists) return c

              // Reconcile pending optimistic message if this is sender's echo
              let updatedMessages: Message[]
              if (isMine) {
                const pendingIdx = c.messages.findIndex((m) => m.status === 'pending' && m.text === text)
                if (pendingIdx !== -1) {
                  updatedMessages = c.messages.map((m, idx) => (idx === pendingIdx ? { ...incoming, status: 'sent' } : m))
                } else {
                  updatedMessages = [...c.messages, incoming]
                }
              } else {
                updatedMessages = [...c.messages, incoming]
              }

              return {
                ...c,
                preview: isMine ? `You: ${text}` : text,
                time: timeStr,
                unread: String(c.id) === String(activeIdRef.current) ? 0 : (c.unread || 0) + 1,
                messages: updatedMessages,
              }
            }
            return c
          })
        )
      } else {
        messagingService.getConversations().then(async (fresh) => {
          if (!fresh) return
          const targetMsgs = await messagingService.getMessages(String(convId)).catch(() => null)
          setConversations((cur) => {
            if (cur.some((c) => String(c.id) === String(convId))) return cur
            const found = fresh.find((c) => String(c.id) === String(convId))
            if (!found) return fresh
            return [
              {
                ...found,
                unread: String(found.id) === String(activeIdRef.current) ? 0 : Math.max(1, found.unread || 0),
                messages: targetMsgs && targetMsgs.length > 0 ? targetMsgs : found.messages,
              },
              ...cur,
            ]
          })
        }).catch(() => {})
      }
    })

    const unsubRead = realtimeService.on<{ conversation_id?: string | number; conversationId?: string | number; read_by?: string }>('message.read', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      if (!convId) return
      setConversations((prev) =>
        prev.map((c) => {
          if (String(c.id) === String(convId)) {
            return {
              ...c,
              unread: 0,
              messages: c.messages.map((m) => (m.mine ? { ...m, read: true } : m)),
            }
          }
          return c
        })
      )
    })

    const unsubTypingStart = realtimeService.on<{ conversation_id?: string | number; conversationId?: string | number; user_id?: string }>('typing.started', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      if (String(convId) === String(activeIdRef.current) && payload?.user_id !== user.id) {
        setIsTyping(true)
      }
    })

    const unsubTypingStop = realtimeService.on<{ conversation_id?: string | number; conversationId?: string | number; user_id?: string }>('typing.stopped', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      if (String(convId) === String(activeIdRef.current) && payload?.user_id !== user.id) {
        setIsTyping(false)
      }
    })

    const unsubDeleted = realtimeService.on<{ conversation_id?: string | number; conversationId?: string | number; message_id?: string | number; messageId?: string | number; scope?: string }>('message.deleted', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const msgId = payload?.message_id || payload?.messageId
      if (!convId || !msgId) return

      // Purge from local search index immediately
      searchService.removeMessage(String(msgId)).catch(() => {})

      const existingConv = conversationsRef.current.find((c) => String(c.id) === String(convId))
      const existingMsg = existingConv?.messages.find((m) => String(m.id) === String(msgId))
      const removedMediaUrl = existingMsg?.attachmentDetails?.url
      setConversations((prev) =>
        prev.map((c) => {
          if (String(c.id) === String(convId)) {
            return {
              ...c,
              messages: c.messages.map((m) => {
                if (String(m.id) === String(msgId)) {
                  return {
                    ...m,
                    deletedForAll: true,
                    text: 'This message was deleted',
                    attachment: false,
                    attachmentDetails: undefined,
                  }
                }
                return m
              }),
            }
          }
          return c
        })
      )
      if (removedMediaUrl) {
        setActiveMediaPreview((cur) => (cur && cur.url === removedMediaUrl ? null : cur))
      }
    })

    const unsubEdited = realtimeService.on<{
      id?: string | number
      conversation_id?: string | number
      conversationId?: string | number
      message_id?: string | number
      messageId?: string | number
      sender_id?: string
      senderId?: string
      body?: string
      text?: string
      is_encrypted?: boolean
      ciphertext?: string
      ephemeral_key?: string
      nonce?: string
    }>('message.edited', async (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const msgId = payload?.id || payload?.message_id || payload?.messageId
      if (!convId || !msgId) return

      let newBody = payload?.body || payload?.text || ''
      let decryptionStatus: Message['decryptionStatus'] = undefined
      let decryptionError: string | undefined = undefined

      if (payload?.is_encrypted && payload?.ciphertext && payload?.ephemeral_key && payload?.nonce) {
        const senderId = payload.sender_id || payload.senderId
        const isMine = senderId ? senderId === user.id : false
        try {
          let senderSigningKey: string | undefined
          if (isMine) {
            const myIdentity = await cryptoService.ensureIdentityKeys()
            senderSigningKey = myIdentity.ed25519.publicKey
          } else if (senderId) {
            senderSigningKey = await cryptoService.resolveSenderSigningKey(senderId)
          }

          newBody = await cryptoService.decryptMessage(
            payload.ephemeral_key,
            payload.nonce,
            payload.ciphertext,
            {
              expectedConversationId: String(convId),
              expectedSenderId: senderId,
              senderSigningKey,
              throwOnError: true,
            }
          )
          decryptionStatus = 'decrypted'
        } catch (err: unknown) {
          console.warn('Realtime edit decryption failed:', err)
          newBody = '[Encrypted message]'
          if (err instanceof E2EEDecryptionError) {
            decryptionStatus = err.code
            decryptionError = err.message
          } else {
            decryptionStatus = 'failed'
            decryptionError = err instanceof Error ? err.message : 'Decryption failed'
          }
        }
      } else if (payload?.is_encrypted || payload?.ciphertext || payload?.ephemeral_key || payload?.nonce) {
        newBody = '[Encrypted message]'
        decryptionStatus = 'failed'
        decryptionError = 'Incomplete encrypted edit payload'
      }

      if (!newBody) return

      setConversations((prev) =>
        prev.map((c) => {
          if (String(c.id) === String(convId)) {
            return {
              ...c,
              messages: c.messages.map((m) =>
                String(m.id) === String(msgId)
                  ? {
                      ...m,
                      text: newBody,
                      isEdited: true,
                      ...(decryptionStatus ? { decryptionStatus, decryptionError } : {}),
                    }
                  : m
              ),
            }
          }
          return c
        })
      )
    })

    const unsubReactionAdded = realtimeService.on<ReactionEventPayload>('message.reaction_added', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const msgId = payload?.message_id || payload?.messageId
      const reaction = payload?.reaction
      const userId = payload?.user_id || payload?.userId
      if (!convId || !msgId || !reaction) return

      setConversations((prev) =>
        prev.map((c) => {
          if (String(c.id) === String(convId)) {
            return {
              ...c,
              messages: c.messages.map((m) => {
                if (String(m.id) !== String(msgId)) return m
                const cur = m.reactions || []
                const had = cur.find((r) => r.reaction === reaction)
                let updatedReactions: ReactionSummary[]
                if (had) {
                  const existingUsers = had.users || []
                  if (userId && existingUsers.includes(userId)) {
                    return m // Idempotent: user already reacted with this emoji
                  }
                  const newUsers = userId ? [...existingUsers, userId] : existingUsers
                  updatedReactions = cur.map((r) =>
                    r.reaction === reaction
                      ? {
                          ...r,
                          count: newUsers.length || r.count + 1,
                          users: newUsers,
                          reactedByMe: userId === user.id ? true : Boolean(r.reactedByMe),
                        }
                      : r
                  )
                } else {
                  updatedReactions = [
                    ...cur,
                    {
                      reaction,
                      count: 1,
                      users: userId ? [userId] : [],
                      reactedByMe: userId === user.id,
                    },
                  ]
                }
                return { ...m, reactions: updatedReactions }
              }),
            }
          }
          return c
        })
      )
    })

    const unsubReactionRemoved = realtimeService.on<ReactionEventPayload>('message.reaction_removed', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const msgId = payload?.message_id || payload?.messageId
      const reaction = payload?.reaction
      const userId = payload?.user_id || payload?.userId
      if (!convId || !msgId || !reaction) return

      setConversations((prev) =>
        prev.map((c) => {
          if (String(c.id) === String(convId)) {
            return {
              ...c,
              messages: c.messages.map((m) => {
                if (String(m.id) !== String(msgId)) return m
                const cur = m.reactions || []
                const had = cur.find((r) => r.reaction === reaction)
                if (!had) return m

                const newUsers = (had.users || []).filter((u) => u !== userId)
                const newCount = userId ? newUsers.length : Math.max(0, had.count - 1)
                let updatedReactions: ReactionSummary[]

                if (newCount <= 0) {
                  updatedReactions = cur.filter((r) => r.reaction !== reaction)
                } else {
                  updatedReactions = cur.map((r) =>
                    r.reaction === reaction
                      ? {
                          ...r,
                          count: newCount,
                          users: newUsers,
                          reactedByMe: userId === user.id ? false : Boolean(r.reactedByMe),
                        }
                      : r
                  )
                }
                return { ...m, reactions: updatedReactions }
              }),
            }
          }
          return c
        })
      )
    })

    const unsubPinnedUpdated = realtimeService.on<PinnedEventPayload>('conversation.pinned_updated', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const msgId = payload?.message_id || payload?.messageId
      const action = payload?.action
      if (!convId || !msgId || !action) return

      setConversations((prev) =>
        prev.map((c) => {
          if (String(c.id) === String(convId)) {
            const isPinned = action === 'pinned'
            const updatedMessages = c.messages.map((m) =>
              String(m.id) === String(msgId) ? { ...m, isPinned } : m
            )
            const curPinned = c.pinnedMessages || []
            let newPinned: Message[]
            if (isPinned) {
              const alreadyInPins = curPinned.some((p) => String(p.id) === String(msgId))
              if (alreadyInPins) {
                newPinned = curPinned
              } else {
                const targetMsg = updatedMessages.find((m) => String(m.id) === String(msgId))
                newPinned = targetMsg ? [{ ...targetMsg, isPinned: true }, ...curPinned] : curPinned
              }
            } else {
              newPinned = curPinned.filter((p) => String(p.id) !== String(msgId))
            }
            return {
              ...c,
              messages: updatedMessages,
              pinnedMessages: newPinned,
            }
          }
          return c
        })
      )
    })

    const unsubViewOnceConsumed = realtimeService.on<ViewOnceConsumedPayload>('message.view_once_consumed', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const fileId = payload?.file_id || payload?.fileId || payload?.message_id || payload?.messageId
      if (!convId || !fileId) return

      setConversations((prev) =>
        prev.map((c) => {
          if (String(c.id) === String(convId)) {
            return {
              ...c,
              messages: c.messages.map((m) => {
                if (String(m.attachmentDetails?.id) === String(fileId) || String(m.id) === String(fileId)) {
                  return {
                    ...m,
                    viewOnceConsumed: true,
                    attachmentDetails: m.attachmentDetails
                      ? { ...m.attachmentDetails, viewOnceConsumed: true }
                      : undefined,
                  }
                }
                return m
              }),
            }
          }
          return c
        })
      )
    })

    const unsubMemberAdded = realtimeService.on<GroupMemberAddedPayload>('group.member_added', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const members = payload?.members || []
      if (!convId) return

      const addedMe = members.some((m) => String(m.id) === String(user.id))
      if (addedMe) {
        messagingService.getConversations().then((fresh) => {
          if (fresh) setConversations(fresh)
        }).catch(() => {})
        showToast('You were added to a new group')
      } else {
        setConversations((prev) =>
          prev.map((c) => {
            if (String(c.id) === String(convId)) {
              return {
                ...c,
                memberCount: (c.memberCount || 0) + (members.length || 1),
              }
            }
            return c
          })
        )
      }
    })

    const unsubMemberRemoved = realtimeService.on<GroupMemberRemovedPayload>('group.member_removed', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const targetUserId = payload?.user_id || payload?.userId
      if (!convId || !targetUserId) return

      if (String(targetUserId) === String(user.id)) {
        setConversations((prev) => prev.filter((c) => String(c.id) !== String(convId)))
        if (String(activeIdRef.current) === String(convId)) {
          setActiveId('')
        }
        showToast('You are no longer a participant in this group')
      } else {
        setConversations((prev) =>
          prev.map((c) => {
            if (String(c.id) === String(convId)) {
              return {
                ...c,
                memberCount: Math.max(1, (c.memberCount || 1) - 1),
              }
            }
            return c
          })
        )
      }
    })

    const unsubMemberLeft = realtimeService.on<GroupMemberLeftPayload>('group.member_left', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const targetUserId = payload?.user_id || payload?.userId
      if (!convId || !targetUserId) return

      if (String(targetUserId) === String(user.id)) {
        setConversations((prev) => prev.filter((c) => String(c.id) !== String(convId)))
        if (String(activeIdRef.current) === String(convId)) {
          setActiveId('')
        }
      } else {
        setConversations((prev) =>
          prev.map((c) => {
            if (String(c.id) === String(convId)) {
              return {
                ...c,
                memberCount: Math.max(1, (c.memberCount || 1) - 1),
              }
            }
            return c
          })
        )
      }
    })

    const unsubMemberJoined = realtimeService.on<GroupMemberJoinedPayload>('group.member_joined', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const targetUserId = payload?.user_id || payload?.userId
      if (!convId) return

      if (String(targetUserId) !== String(user.id)) {
        setConversations((prev) =>
          prev.map((c) => {
            if (String(c.id) === String(convId)) {
              return {
                ...c,
                memberCount: (c.memberCount || 0) + 1,
              }
            }
            return c
          })
        )
      }
    })

    const unsubRoleUpdated = realtimeService.on<GroupRoleUpdatedPayload>('group.role_updated', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const targetUserId = payload?.user_id || payload?.userId
      const role = payload?.role
      if (!convId || !targetUserId || !role) return

      if (String(targetUserId) === String(user.id)) {
        setConversations((prev) =>
          prev.map((c) => {
            if (String(c.id) === String(convId)) {
              return {
                ...c,
                myRole: role,
              }
            }
            return c
          })
        )
        showToast(`Your group role was updated to ${role}`)
      }
    })

    const unsubGroupUpdated = realtimeService.on<GroupUpdatedPayload>('group.updated', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      if (!convId) return

      setConversations((prev) =>
        prev.map((c) => {
          if (String(c.id) === String(convId)) {
            return {
              ...c,
              name: payload.title || c.name,
              title: payload.title || c.title,
              description: payload.description !== undefined ? payload.description : c.description,
              avatarUrl: payload.avatar_url || payload.avatarUrl || c.avatarUrl,
              isPublic: payload.is_public !== undefined ? payload.is_public : (payload.isPublic !== undefined ? payload.isPublic : c.isPublic),
            }
          }
          return c
        })
      )
    })

    const unsubConvDeleted = realtimeService.on<ConversationDeletedPayload>('conversation.deleted', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      if (!convId) return

      setConversations((prev) => prev.filter((c) => String(c.id) !== String(convId)))
      setActiveId((cur) => (String(cur) === String(convId) ? '' : cur))
    })

    const unsubExpired = realtimeService.on<{
      conversation_id?: string | number
      conversationId?: string | number
      message_id?: string | number
      messageId?: string | number
      id?: string | number
      message_ids?: Array<string | number>
      messageIds?: Array<string | number>
    }>('message.expired', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const ids = new Set<string>()
      const singleId = payload?.message_id || payload?.messageId || payload?.id
      if (singleId !== undefined) ids.add(String(singleId))
      for (const id of payload?.message_ids || payload?.messageIds || []) {
        ids.add(String(id))
      }
      if (ids.size === 0) return

      ids.forEach((id) => searchService.removeMessage(id).catch(() => {}))
      const removedUrls = new Set<string>()
      setConversations((prev) =>
        prev.map((c) => {
          if (convId && String(c.id) !== String(convId)) return c
          const nextMessages = c.messages.filter((m) => {
            if (ids.has(String(m.id))) {
              if (m.attachmentDetails?.url) removedUrls.add(m.attachmentDetails.url)
              return false
            }
            return true
          })
          return nextMessages.length === c.messages.length ? c : { ...c, messages: nextMessages }
        })
      )
      if (removedUrls.size > 0) {
        setActiveMediaPreview((cur) => (cur && removedUrls.has(cur.url) ? null : cur))
      }
    })

    return () => {
      unsubCreated()
      unsubRead()
      unsubTypingStart()
      unsubTypingStop()
      unsubDeleted()
      unsubExpired()
      unsubEdited()
      unsubReactionAdded()
      unsubReactionRemoved()
      unsubPinnedUpdated()
      unsubViewOnceConsumed()
      unsubMemberAdded()
      unsubMemberRemoved()
      unsubMemberLeft()
      unsubMemberJoined()
      unsubRoleUpdated()
      unsubGroupUpdated()
      unsubConvDeleted()
      realtimeService.disconnect()
    }
  }, [user.id])

  // Active disappearing-message client enforcement & expired media scrub
  useEffect(() => {
    if (!user.id) return
    const purgeExpired = () => {
      const nowMs = Date.now()
      const expiredIds: string[] = []
      const expiredUrls = new Set<string>()
      setConversations((prev) => {
        let changed = false
        const next = prev.map((c) => {
          const remaining = c.messages.filter((m) => {
            if (!m.expiresAt) return true
            const expMs = new Date(m.expiresAt).getTime()
            if (Number.isNaN(expMs) || expMs > nowMs) return true
            expiredIds.push(String(m.id))
            if (m.attachmentDetails?.url) expiredUrls.add(m.attachmentDetails.url)
            changed = true
            return false
          })
          return remaining.length === c.messages.length ? c : { ...c, messages: remaining }
        })
        return changed ? next : prev
      })
      for (const id of expiredIds) {
        searchService.removeMessage(id).catch(() => {})
      }
      if (expiredUrls.size > 0) {
        setActiveMediaPreview((cur) => (cur && expiredUrls.has(cur.url) ? null : cur))
      }
    }

    // Purge any stale disappearing messages persisted in IndexedDB across browser restarts/sleep
    purgeExpired()
    searchService.purgeExpired().catch(() => {})

    const timer = window.setInterval(purgeExpired, 1000)
    const onVisibility = () => {
      if (document.visibilityState === 'visible') {
        purgeExpired()
        searchService.purgeExpired().catch(() => {})
      }
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [user.id])

  const clearLocalSessionState = () => {
    try {
      realtimeService.disconnect()
      activeUploadAbortRef.current?.abort()
      activeUploadAbortRef.current = null
      apiClient.setCurrentUser(null)
      apiClient.clearInFlightRequests()
      cryptoService.clearUserContext()
      searchService.clearUserContext()
      if ('clearUserContext' in messagingService && typeof (messagingService as { clearUserContext?: () => void }).clearUserContext === 'function') {
        (messagingService as { clearUserContext: () => void }).clearUserContext()
      }
    } catch {
      // non-blocking
    }
    setUploadProgress(null)
    setIdentityRecoveryNeeded(false)
    setForwardModalOpen(false)
    setForwardTargetMessage(null)
    setGroupSettingsOpen(false)
    setVerifySafetyModalOpen(false)
    setActiveMediaPreview(null)
    setEditingMessage(null)
    setReplyingTo(null)
  }

  // Immediate fail-closed logout when HTTP or WebSocket reports revoked/expired session
  useEffect(() => {
    if (typeof window === 'undefined' || isMockMode) return
    const onUnauthorized = () => {
      clearLocalSessionState()
      setUser(emptyUser)
      setConversations([])
      setActiveId('')
      setRoute('auth')
      showToast('Your session expired or was revoked. Please sign in again.')
    }
    window.addEventListener('veza:unauthorized', onUnauthorized)
    return () => window.removeEventListener('veza:unauthorized', onUnauthorized)
  }, [])

  const activeConversation = conversations.find((c) => String(c.id) === String(activeId))

  useEffect(() => {
    if (forwardModalOpen && !forwardTargetMessage && activeConversation?.messages?.length) {
      const forwardable = activeConversation.messages.find(
        (m) => !m.isViewOnce && !m.attachmentDetails?.isViewOnce
      )
      if (forwardable) {
        setForwardTargetMessage(forwardable)
      }
    }
  }, [forwardModalOpen, forwardTargetMessage, activeConversation])

  // Check contact key pinning status for security warnings
  useEffect(() => {
    let active = true
    if (!activeConversation) {
      Promise.resolve().then(() => {
        if (active) setContactKeyChanged(false)
      })
      return () => {
        active = false
      }
    }
    const contactId = activeConversation.otherUserId || String(activeConversation.id)
    tofuPinStore.getPin(contactId).then((pin) => {
      if (active) setContactKeyChanged(pin?.status === 'key_changed')
    }).catch(() => {})
    return () => {
      active = false
    }
  }, [activeConversation])

  const handleAcceptKeyChange = async () => {
    if (!activeConversation) return
    const contactId = activeConversation.otherUserId || String(activeConversation.id)
    const pin = await tofuPinStore.getPin(contactId)
    if (pin && pin.history.length > 0) {
      const lastEvent = pin.history[pin.history.length - 1]
      await tofuPinStore.acceptNewIdentity(
        contactId,
        lastEvent.newIdentityPublicKey,
        lastEvent.newIdentitySigningKey
      )
      setContactKeyChanged(false)
      showToast(`Accepted updated security identity for ${activeConversation.name}`)
    }
  }

  // Theme & Appearance synchronization
  useEffect(() => {
    const applyTheme = (val: Theme) => {
      const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches
      const effective = val === 'system' ? (prefersDark ? 'dark' : 'light') : val
      document.documentElement.dataset.theme = effective
    }

    applyTheme(settings.theme || 'dark')
    document.documentElement.dataset.accent = settings.accentColor || 'champagne'
    document.documentElement.dataset.fontSize = settings.fontSize || 'medium'
    document.documentElement.dataset.chatWidth = settings.chatWidth || 'medium'
    document.documentElement.dataset.messageStyle = settings.messageStyle || 'rounded'
    document.documentElement.dataset.animations = settings.chatAnimations !== false ? 'enabled' : 'disabled'

    const media = window.matchMedia('(prefers-color-scheme: dark)')
    const handleMediaChange = () => {
      if (settings.theme === 'system') applyTheme('system')
    }
    media.addEventListener('change', handleMediaChange)
    return () => media.removeEventListener('change', handleMediaChange)
  }, [settings.theme, settings.accentColor, settings.fontSize, settings.chatWidth, settings.messageStyle, settings.chatAnimations])

  // Toast auto-dismiss
  useEffect(() => {
    if (!notice) return
    const timer = setTimeout(() => setNotice(''), 3000)
    return () => clearTimeout(timer)
  }, [notice])

  // Older messages pagination handler
  const handleLoadOlderMessages = async (isRetry = false) => {
    if (!activeId) return
    const targetConvId = String(activeId)

    if (!initialLoadCompletedRef.current.has(targetConvId) && !isRetry) {
      return
    }

    if (hasMoreMapRef.current.get(targetConvId) === false && !isRetry) {
      return
    }

    if (isLoadingOlderRef.current) {
      return
    }

    if (loadOlderErrorRef.current && !isRetry) {
      return
    }

    const currentConv = conversations.find((c) => String(c.id) === targetConvId)
    if (!currentConv || currentConv.messages.length === 0) {
      return
    }

    // Oldest displayed message is at index 0 (chronological order)
    const oldestMsg = currentConv.messages[0]
    const beforeTimestamp = oldestMsg.createdAt || (oldestMsg.time ? new Date().toISOString() : undefined)
    const beforeId = String(oldestMsg.id)

    if (!beforeTimestamp && !beforeId) {
      return
    }

    isLoadingOlderRef.current = true
    setIsLoadingOlder(true)
    loadOlderErrorRef.current = null
    setLoadOlderError(null)

    // Capture scroll geometry for preservation before state change
    const container = chatScrollRef.current
    if (container && activeIdRef.current === targetConvId) {
      const containerRect = container.getBoundingClientRect()
      const rows = Array.from(container.querySelectorAll<HTMLElement>('.message-row'))
      const anchorRow = rows.find((r) => r.getBoundingClientRect().top >= containerRect.top) || rows[0]
      scrollAdjustRef.current = {
        convId: targetConvId,
        prevScrollHeight: container.scrollHeight,
        prevScrollTop: container.scrollTop,
        anchorId: anchorRow?.id || undefined,
        anchorOffset: anchorRow ? anchorRow.getBoundingClientRect().top - containerRect.top : undefined,
      }
    }

    try {
      const olderMsgs = await messagingService.getMessages(targetConvId, {
        limit: 50,
        before: beforeTimestamp,
        before_id: beforeId,
      })

      const hasMore = olderMsgs.length >= 50
      hasMoreMapRef.current.set(targetConvId, hasMore)

      if (activeIdRef.current === targetConvId) {
        setHasReachedEnd(!hasMore)
      }

      if (olderMsgs.length === 0) {
        scrollAdjustRef.current = null
        return
      }

      // Mark that we are prepending so auto-scroll to bottom is suppressed
      isPrependingRef.current = true

      setConversations((prev) =>
        prev.map((c) => {
          if (String(c.id) !== targetConvId) return c
          const existingIds = new Set(c.messages.map((m) => String(m.id)))
          const uniqueOlder = olderMsgs.filter((m) => !existingIds.has(String(m.id)))
          return {
            ...c,
            messages: [...uniqueOlder, ...c.messages],
          }
        })
      )
    } catch (err: unknown) {
      console.warn('Failed to load older messages:', err)
      scrollAdjustRef.current = null
      isPrependingRef.current = false
      if (activeIdRef.current === targetConvId) {
        loadOlderErrorRef.current = 'Failed to load earlier messages.'
        setLoadOlderError('Failed to load earlier messages.')
      }
    } finally {
      isLoadingOlderRef.current = false
      if (activeIdRef.current === targetConvId) {
        setIsLoadingOlder(false)
      }
    }
  }

  // Scroll listener for detecting when user reaches near top
  const handleChatScroll = (e: React.UIEvent<HTMLDivElement>) => {
    const container = e.currentTarget
    if (container.scrollTop <= 80) {
      handleLoadOlderMessages()
    }
  }

  // Synchronous scroll position restoration when older messages are prepended
  useLayoutEffect(() => {
    if (
      scrollAdjustRef.current &&
      chatScrollRef.current &&
      String(activeId) === scrollAdjustRef.current.convId
    ) {
      const container = chatScrollRef.current
      const { prevScrollHeight, prevScrollTop, anchorId, anchorOffset } = scrollAdjustRef.current
      const anchorEl = anchorId ? document.getElementById(anchorId) : null
      if (anchorEl && anchorOffset !== undefined && container.contains(anchorEl)) {
        const containerRect = container.getBoundingClientRect()
        const currentOffset = anchorEl.getBoundingClientRect().top - containerRect.top
        const delta = currentOffset - anchorOffset
        if (Math.abs(delta) > 0.1) {
          container.scrollTop += delta
        }
      } else {
        const newScrollHeight = container.scrollHeight
        const heightDiff = newScrollHeight - prevScrollHeight
        if (heightDiff > 0) {
          container.scrollTop = prevScrollTop + heightDiff
        }
      }
      scrollAdjustRef.current = null
    }
  }, [activeConversation?.messages, activeId])

  // Auto-scroll chat to bottom on new messages
  useEffect(() => {
    if (isPrependingRef.current) {
      isPrependingRef.current = false
      return
    }
    if (chatScrollRef.current) {
      chatScrollRef.current.scrollTop = chatScrollRef.current.scrollHeight
    }
  }, [activeConversation?.messages.length, isTyping, mobileChatOpen])

  // Keyboard shortcut listener (⌘K for search)
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault()
        setRoute('chats')
        const searchInput = document.querySelector<HTMLInputElement>('.sidebar-search-input')
        searchInput?.focus()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [])

  const showToast = (text: string) => setNotice(text)

  useEffect(() => {
    const handleResize = () => {
      if (typeof window !== 'undefined' && window.innerWidth >= 768) {
        setMobileChatOpen(false)
      }
    }
    window.addEventListener('resize', handleResize)
    return () => window.removeEventListener('resize', handleResize)
  }, [])

  const openRoute = (next: NavRoute | AppRoute) => {
    if (next === 'contacts') {
      setRoute('chats')
      setSearchQuery('')
      setMobileChatOpen(false)
      return
    }
    setRoute(next as AppRoute)
    setSearchQuery('')
    if (next === 'chats') {
      setMobileChatOpen(false)
    }
  }

  const selectConversation = (id: number | string) => {
    if (typingTimerRef.current) {
      clearTimeout(typingTimerRef.current)
      typingTimerRef.current = null
    }
    setIsTyping(false)
    setEditingMessage(null)
    setReplyingTo(null)
    setActiveId(id)
    if (typeof window !== 'undefined' && window.innerWidth < 768) {
      setMobileChatOpen(true)
    }
    setRoute('chats')
    // Restore preserved draft for this conversation
    if (typeof window !== 'undefined') {
      const savedDraft = localStorage.getItem(`veza_draft_${id}`) || ''
      setDraft(savedDraft)
    }
    setConversations((items) =>
      items.map((item) => (String(item.id) === String(id) ? { ...item, unread: 0 } : item))
    )
    if (settings.readReceipts !== false) {
      messagingService.markMessageRead(id, 'all').catch(() => {})
    }
  }

  const handleDraftChange = (newDraft: string) => {
    setDraft(newDraft)
    if (typeof window !== 'undefined' && activeId) {
      if (newDraft) {
        localStorage.setItem(`veza_draft_${activeId}`, newDraft)
      } else {
        localStorage.removeItem(`veza_draft_${activeId}`)
      }
    }
    if (!isMockMode && activeId && settings.typingIndicator !== false) {
      realtimeService.emit('typing.started', { conversation_id: activeId, user_id: user.id })
      if (typingTimerRef.current) clearTimeout(typingTimerRef.current)
      typingTimerRef.current = setTimeout(() => {
        if (settings.typingIndicator !== false) {
          realtimeService.emit('typing.stopped', { conversation_id: activeId, user_id: user.id })
        }
      }, 2500)
    }
  }

  const sendMessage = async (overrideText?: string, retryId?: number | string) => {
    const cleanText = (overrideText ?? draft).trim()
    if (!cleanText || !activeConversation) return

    if (typingTimerRef.current) {
      clearTimeout(typingTimerRef.current)
      typingTimerRef.current = null
      if (settings.typingIndicator !== false) {
        realtimeService.emit('typing.stopped', { conversation_id: activeId, user_id: user.id })
      }
    }

    if (!overrideText) {
      setDraft('')
      if (typeof window !== 'undefined' && activeId) {
        localStorage.removeItem(`veza_draft_${activeId}`)
      }
    }

    const recipientId = activeConversation?.otherUserId || messagingService.getOtherUserId(activeId)

    // Handle Edit Mode
    if (editingMessage) {
      const editTarget = editingMessage
      setEditingMessage(null)
      try {
        const updated = await messagingService.editMessage(activeId, editTarget.id, cleanText, recipientId)
        setConversations((items) =>
          items.map((item) =>
            item.id === activeId
              ? {
                  ...item,
                  messages: item.messages.map((m) => (m.id === editTarget.id ? updated : m)),
                }
              : item
          )
        )
        showToast('Message edited')
      } catch (err) {
        console.error('Failed to edit message:', err)
        showToast('Failed to edit message')
      }
      return
    }

    // Handle Reply state
    const currentReply = replyingTo
    setReplyingTo(null)

    const tempId = retryId ?? `temp-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`
    const optimisticTime = new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date())

    const optimisticMessage: Message = {
      id: tempId,
      conversationId: activeId,
      senderId: user.id,
      text: cleanText,
      time: optimisticTime,
      mine: true,
      read: false,
      status: 'pending',
      replyToId: currentReply?.id ? String(currentReply.id) : undefined,
      replySnippet: currentReply
        ? {
            id: currentReply.id,
            senderName: currentReply.mine ? 'You' : undefined,
            text: currentReply.text,
          }
        : undefined,
    }

    // 1. Immediate optimistic UI update (zero delay)
    setConversations((items) =>
      items.map((item) => {
        if (item.id === activeId) {
          const filtered = retryId ? item.messages.filter((m) => m.id !== retryId) : item.messages
          return {
            ...item,
            preview: `You: ${cleanText}`,
            time: 'now',
            messages: [...filtered, optimisticMessage],
          }
        }
        return item
      })
    )

    // 2. Perform network transport & encryption
    try {
      const sentMessage = await messagingService.sendMessage(activeId, cleanText, recipientId, {
        replyToId: currentReply?.id ? String(currentReply.id) : undefined,
        replySnippet: currentReply
          ? {
              id: currentReply.id,
              senderName: currentReply.mine ? 'You' : undefined,
              text: currentReply.text,
            }
          : undefined,
      })

      // 3. Reconcile optimistic message with confirmed server message
      setConversations((items) =>
        items.map((item) => {
          if (item.id === activeId) {
            return {
              ...item,
              messages: item.messages.map((m) =>
                m.id === tempId ? { ...sentMessage, status: 'sent' } : m
              ),
            }
          }
          return item
        })
      )
    } catch (err: unknown) {
      console.error('Failed to send message:', err)
      // 4. Mark optimistic message as failed with retry capability
      setConversations((items) =>
        items.map((item) => {
          if (item.id === activeId) {
            return {
              ...item,
              messages: item.messages.map((m) =>
                m.id === tempId ? { ...m, status: 'failed' } : m
              ),
            }
          }
          return item
        })
      )
      const errName = (err as Error)?.name || ''
      const errMsg = (err as Error)?.message || ''
      if (errName === 'KeyPinningMismatchError' || errMsg.includes('key changed') || errMsg.includes('TOFU')) {
        setContactKeyChanged(true)
        showToast('Contact encryption key changed. Review security alert.')
      } else {
        showToast(err instanceof Error ? err.message : 'Message failed to send. Check network.')
      }
    }

    // Simulate contact reply for active conversation ONLY in mock preview mode
    if (isMockMode && activeConversation.online) {
      setTimeout(() => {
        setIsTyping(true)
        setTimeout(() => {
          setIsTyping(false)
          const replyTime = new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date())
          const replyText = 'That sounds wonderful. Let’s talk more tomorrow!'
          const replyMessage: Message = {
            id: Date.now(),
            conversationId: activeId,
            text: replyText,
            time: replyTime,
            mine: false,
            read: true,
          }

          setConversations((prev) =>
            prev.map((c) =>
              c.id === activeId
                ? {
                    ...c,
                    preview: replyText,
                    time: 'now',
                    messages: [...c.messages, replyMessage],
                  }
                : c
            )
          )
        }, 1600)
      }, 700)
    }
  }

  const appendConfirmedMessage = (convId: number | string, preview: string, sent: Message) => {
    setConversations((items) =>
      items.map((item) => {
        if (String(item.id) !== String(convId)) return item
        const exists = item.messages.some((m) => String(m.id) === String(sent.id))
        return {
          ...item,
          preview,
          time: 'now',
          messages: exists
            ? item.messages.map((m) => (String(m.id) === String(sent.id) ? { ...m, ...sent } : m))
            : [...item.messages, sent],
        }
      })
    )
  }

  const handleSendVoice = async (blob: Blob, duration: number, waveform: number[]) => {
    if (!activeConversation) return
    const targetConvId = activeId
    const abortController = new AbortController()
    activeUploadAbortRef.current = abortController
    activeRetryUploadRef.current = () => handleSendVoice(blob, duration, waveform)
    const fileName = `voice-note-${Date.now()}.webm`
    setUploadProgress({
      fileName,
      fileSize: blob.size,
      loadedBytes: 0,
      totalBytes: blob.size,
      percentage: 0,
      speedBytesPerSec: 0,
      estimatedRemainingSec: 0,
      status: 'uploading',
    })

    try {
      const recipientId = activeConversation?.otherUserId || messagingService.getOtherUserId(activeId)
      const sent = await messagingService.sendVoiceMessage(
        activeId,
        blob,
        duration,
        waveform,
        recipientId,
        (p) => {
          setUploadProgress({
            fileName,
            fileSize: blob.size,
            loadedBytes: p.loaded,
            totalBytes: p.total || blob.size,
            percentage: p.percentage,
            speedBytesPerSec: p.speedBytesPerSec,
            estimatedRemainingSec: p.estimatedRemainingSec,
            status: p.percentage >= 99 ? 'processing' : 'uploading',
          })
        },
        abortController.signal
      )
      setUploadProgress({
        fileName,
        fileSize: blob.size,
        loadedBytes: blob.size,
        totalBytes: blob.size,
        percentage: 100,
        speedBytesPerSec: 0,
        estimatedRemainingSec: 0,
        status: 'completed',
      })
      setTimeout(() => {
        setUploadProgress(null)
      }, 1000)

      appendConfirmedMessage(targetConvId, `🎤 Voice message (${duration}s)`, sent)
      showToast('Voice message sent')
    } catch (err: unknown) {
      if ((err as Error)?.name === 'AbortError' || abortController.signal.aborted) {
        setUploadProgress(null)
        showToast('Voice upload cancelled')
        return
      }
      console.error('Failed to send voice message:', err)
      setUploadProgress((prev) =>
        prev
          ? {
              ...prev,
              status: 'failed',
              error: err instanceof Error ? err.message : 'Upload failed',
            }
          : null
      )
      showToast('Failed to send voice message')
    } finally {
      if (activeUploadAbortRef.current === abortController) {
        activeUploadAbortRef.current = null
      }
    }
  }

  const handleAttachViewOnce = async (file: File) => {
    if (!activeConversation) return
    const targetConvId = activeId
    const abortController = new AbortController()
    activeUploadAbortRef.current = abortController
    activeRetryUploadRef.current = () => handleAttachViewOnce(file)
    setUploadProgress({
      fileName: file.name,
      fileSize: file.size,
      loadedBytes: 0,
      totalBytes: file.size,
      percentage: 0,
      speedBytesPerSec: 0,
      estimatedRemainingSec: 0,
      status: 'uploading',
    })

    try {
      const recipientId = activeConversation?.otherUserId || messagingService.getOtherUserId(activeId)
      const sent = await messagingService.sendViewOnceMedia(activeId, file, recipientId, {
        onProgress: (p) => {
          setUploadProgress({
            fileName: file.name,
            fileSize: file.size,
            loadedBytes: p.loaded,
            totalBytes: p.total || file.size,
            percentage: p.percentage,
            speedBytesPerSec: p.speedBytesPerSec,
            estimatedRemainingSec: p.estimatedRemainingSec,
            status: p.percentage >= 99 ? 'processing' : 'uploading',
          })
        },
        signal: abortController.signal,
      })
      setUploadProgress({
        fileName: file.name,
        fileSize: file.size,
        loadedBytes: file.size,
        totalBytes: file.size,
        percentage: 100,
        speedBytesPerSec: 0,
        estimatedRemainingSec: 0,
        status: 'completed',
      })
      setTimeout(() => {
        setUploadProgress(null)
      }, 1000)

      appendConfirmedMessage(targetConvId, '🔥 View Once Media', sent)
      showToast('View Once media sent (expires after 1 view)')
    } catch (err: unknown) {
      if ((err as Error)?.name === 'AbortError' || abortController.signal.aborted) {
        setUploadProgress(null)
        showToast('Upload cancelled')
        return
      }
      console.error('Failed to send view once media:', err)
      setUploadProgress((prev) =>
        prev
          ? {
              ...prev,
              status: 'failed',
              error: err instanceof Error ? err.message : 'Upload failed',
            }
          : null
      )
      showToast('Failed to send view once media')
    } finally {
      if (activeUploadAbortRef.current === abortController) {
        activeUploadAbortRef.current = null
      }
    }
  }

  const handleDeleteMessage = async (msg: Message, scope: 'me' | 'everyone') => {
    try {
      await messagingService.deleteMessage(activeId, msg.id, scope)
      setConversations((items) =>
        items.map((item) =>
          item.id === activeId
            ? {
                ...item,
                messages:
                  scope === 'everyone'
                    ? item.messages.map((m) =>
                        m.id === msg.id
                          ? { ...m, text: 'This message was deleted', deletedForAll: true, attachment: false }
                          : m
                      )
                    : item.messages.filter((m) => m.id !== msg.id),
              }
            : item
        )
      )
      showToast(scope === 'everyone' ? 'Deleted for everyone' : 'Deleted for you')
    } catch (err) {
      console.error('Failed to delete message:', err)
      showToast('Failed to delete message')
    }
  }

  const handleReact = async (msg: Message, reaction: string) => {
    try {
      const existing = msg.reactions?.find((r) => r.reaction === reaction)
      if (existing?.reactedByMe) {
        await messagingService.removeReaction(activeId, msg.id, reaction)
      } else {
        await messagingService.addReaction(activeId, msg.id, reaction)
      }
      setConversations((items) =>
        items.map((item) =>
          item.id === activeId
            ? {
                ...item,
                messages: item.messages.map((m) => {
                  if (m.id !== msg.id) return m
                  const cur = m.reactions || []
                  const had = cur.find((r) => r.reaction === reaction)
                  let updatedReactions: ReactionSummary[]
                  if (had?.reactedByMe) {
                    updatedReactions = cur
                      .map((r) => (r.reaction === reaction ? { ...r, count: r.count - 1, reactedByMe: false } : r))
                      .filter((r) => r.count > 0)
                  } else if (had) {
                    updatedReactions = cur.map((r) =>
                      r.reaction === reaction ? { ...r, count: r.count + 1, reactedByMe: true } : r
                    )
                  } else {
                    updatedReactions = [...cur, { reaction, count: 1, users: [user.id], reactedByMe: true }]
                  }
                  return { ...m, reactions: updatedReactions }
                }),
              }
            : item
        )
      )
    } catch (err) {
      console.error('Failed to update reaction:', err)
    }
  }

  const handlePinMessage = async (msg: Message) => {
    try {
      await messagingService.pinMessage(activeId, msg.id)
      setConversations((items) =>
        items.map((item) =>
          item.id === activeId
            ? {
                ...item,
                messages: item.messages.map((m) => (m.id === msg.id ? { ...m, isPinned: true } : m)),
                pinnedMessages: [{ ...msg, isPinned: true }, ...(item.pinnedMessages || [])],
              }
            : item
        )
      )
      showToast('Message pinned')
    } catch (err) {
      console.error('Failed to pin message:', err)
      showToast('Failed to pin message')
    }
  }

  const handleUnpinMessage = async (messageId: string | number) => {
    try {
      await messagingService.unpinMessage(activeId, messageId)
      setConversations((items) =>
        items.map((item) =>
          item.id === activeId
            ? {
                ...item,
                messages: item.messages.map((m) => (m.id === messageId ? { ...m, isPinned: false } : m)),
                pinnedMessages: (item.pinnedMessages || []).filter((p) => p.id !== messageId),
              }
            : item
        )
      )
      showToast('Message unpinned')
    } catch (err) {
      console.error('Failed to unpin message:', err)
      showToast('Failed to unpin message')
    }
  }

  const handleSetDisappearingDuration = async (duration: number) => {
    try {
      await messagingService.setDisappearingDuration(activeId, duration)
      setConversations((items) =>
        items.map((item) =>
          item.id === activeId ? { ...item, disappearingDuration: duration } : item
        )
      )
      showToast(duration > 0 ? 'Disappearing messages timer set' : 'Disappearing messages turned off')
    } catch (err) {
      console.error('Failed to set disappearing duration:', err)
      showToast('Failed to update disappearing timer')
    }
  }

  const handleToggleArchive = async (convId: string | number, archived: boolean) => {
    try {
      await messagingService.setConversationArchived(convId, archived)
      setConversations((items) =>
        items.map((item) =>
          item.id === convId ? { ...item, isArchived: archived } : item
        )
      )
      showToast(archived ? 'Conversation archived' : 'Conversation unarchived')
    } catch (err) {
      console.error('Failed to toggle archive:', err)
      showToast('Failed to update archive')
    }
  }

  const handleScrollToMessage = (id: string | number) => {
    const el = document.getElementById(`msg-${id}`)
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'center' })
      el.classList.add('ring-2', 'ring-[#DEC9B2]/60')
      setTimeout(() => el.classList.remove('ring-2', 'ring-[#DEC9B2]/60'), 2000)
    }
  }

  const handleCancelUpload = () => {
    if (activeUploadAbortRef.current) {
      activeUploadAbortRef.current.abort()
      activeUploadAbortRef.current = null
    }
    setUploadProgress(null)
  }

  const handleRetryUpload = () => {
    if (activeRetryUploadRef.current) {
      const retry = activeRetryUploadRef.current
      setUploadProgress(null)
      retry()
    }
  }

  const handleAttachFile = async (file: File) => {
    const targetConvId = activeId
    const abortController = new AbortController()
    activeUploadAbortRef.current = abortController
    activeRetryUploadRef.current = () => handleAttachFile(file)
    setUploadProgress({
      fileName: file.name,
      fileSize: file.size,
      loadedBytes: 0,
      totalBytes: file.size,
      percentage: 0,
      speedBytesPerSec: 0,
      estimatedRemainingSec: 0,
      status: 'uploading',
    })

    try {
      const recipientId = activeConversation?.otherUserId || messagingService.getOtherUserId(activeId)
      const sent = await messagingService.sendAttachment(activeId, file, recipientId, {
        onProgress: (p) => {
          setUploadProgress({
            fileName: file.name,
            fileSize: file.size,
            loadedBytes: p.loaded,
            totalBytes: p.total || file.size,
            percentage: p.percentage,
            speedBytesPerSec: p.speedBytesPerSec,
            estimatedRemainingSec: p.estimatedRemainingSec,
            status: p.percentage >= 99 ? 'processing' : 'uploading',
          })
        },
        signal: abortController.signal,
      })
      setUploadProgress({
        fileName: file.name,
        fileSize: file.size,
        loadedBytes: file.size,
        totalBytes: file.size,
        percentage: 100,
        speedBytesPerSec: 0,
        estimatedRemainingSec: 0,
        status: 'completed',
      })
      setTimeout(() => {
        setUploadProgress(null)
      }, 1000)

      appendConfirmedMessage(targetConvId, `📎 ${file.name}`, sent)
      showToast(`${file.name} sent`)
    } catch (err: unknown) {
      if ((err as Error)?.name === 'AbortError' || abortController.signal.aborted) {
        setUploadProgress(null)
        showToast('Upload cancelled')
        return
      }
      console.error('Failed to attach file:', err)
      setUploadProgress((prev) =>
        prev
          ? {
              ...prev,
              status: 'failed',
              error: err instanceof Error ? err.message : 'Upload failed',
            }
          : null
      )
      showToast(err instanceof Error ? err.message : 'Failed to send attachment.')
    } finally {
      if (activeUploadAbortRef.current === abortController) {
        activeUploadAbortRef.current = null
      }
    }
  }

  const handleAttachImage = async (file: File) => {
    const targetConvId = activeId
    const abortController = new AbortController()
    activeUploadAbortRef.current = abortController
    activeRetryUploadRef.current = () => handleAttachImage(file)
    setUploadProgress({
      fileName: file.name,
      fileSize: file.size,
      loadedBytes: 0,
      totalBytes: file.size,
      percentage: 0,
      speedBytesPerSec: 0,
      estimatedRemainingSec: 0,
      status: 'uploading',
    })

    try {
      const recipientId = activeConversation?.otherUserId || messagingService.getOtherUserId(activeId)
      const sent = await messagingService.sendAttachment(activeId, file, recipientId, {
        onProgress: (p) => {
          setUploadProgress({
            fileName: file.name,
            fileSize: file.size,
            loadedBytes: p.loaded,
            totalBytes: p.total || file.size,
            percentage: p.percentage,
            speedBytesPerSec: p.speedBytesPerSec,
            estimatedRemainingSec: p.estimatedRemainingSec,
            status: p.percentage >= 99 ? 'processing' : 'uploading',
          })
        },
        signal: abortController.signal,
      })
      setUploadProgress({
        fileName: file.name,
        fileSize: file.size,
        loadedBytes: file.size,
        totalBytes: file.size,
        percentage: 100,
        speedBytesPerSec: 0,
        estimatedRemainingSec: 0,
        status: 'completed',
      })
      setTimeout(() => {
        setUploadProgress(null)
      }, 1000)

      appendConfirmedMessage(targetConvId, `🖼️ ${file.name}`, sent)
      showToast(`${file.name} sent`)
    } catch (err: unknown) {
      if ((err as Error)?.name === 'AbortError' || abortController.signal.aborted) {
        setUploadProgress(null)
        showToast('Upload cancelled')
        return
      }
      console.error('Failed to attach image:', err)
      setUploadProgress((prev) =>
        prev
          ? {
              ...prev,
              status: 'failed',
              error: err instanceof Error ? err.message : 'Upload failed',
            }
          : null
      )
      showToast(err instanceof Error ? err.message : 'Failed to send image.')
    } finally {
      if (activeUploadAbortRef.current === abortController) {
        activeUploadAbortRef.current = null
      }
    }
  }

  const handleStartWithUser = async (targetUser: UserProfile) => {
    try {
      const conv = await messagingService.getOrCreateConversation(targetUser.id, targetUser)
      setConversations((prev) => {
        const idx = prev.findIndex((c) => String(c.id) === String(conv.id))
        if (idx >= 0) {
          const updated = [...prev]
          updated[idx] = { ...updated[idx]!, ...conv }
          return updated
        }
        return [conv, ...prev]
      })
      setActiveId(conv.id)
      setSearchQuery('')
      setRoute('chats')
      setMobileChatOpen(true)
      showToast(`Chat with ${targetUser.display_name}`)
    } catch (err: unknown) {
      console.error('Failed to start conversation:', err)
      showToast('Could not initiate conversation with user')
    }
  }

  const handleUpdateSettings = async (updates: Partial<UserSettings>) => {
    try {
      const updated = await settingsService.updateSettings(updates)
      setSettings(updated)
    } catch (err: unknown) {
      console.error('Failed to update settings:', err)
      showToast(err instanceof Error ? err.message : 'Failed to save setting')
    }
  }

  const handleUpdateProfile = async (updates: Partial<User>) => {
    const updated = await profileService.updateProfile({
      displayName: updates.displayName,
      tagline: updates.tagline,
      birthday: updates.birthday,
    })
    setUser((prev) => ({ ...prev, ...updated }))
  }

  const handleUpdateAvatar = async (file: File) => {
    try {
      showToast('Uploading profile picture...')
      const res = await profileService.updateAvatar(file)
      setUser((prev) => ({ ...prev, avatarUrl: res.avatarUrl }))
      showToast('Profile picture updated')
    } catch (err: unknown) {
      console.error('Failed to update avatar:', err)
      showToast(err instanceof Error ? err.message : 'Failed to update profile picture')
    }
  }

  const handleSignOut = async () => {
    clearLocalSessionState()
    try {
      await authService.signOut()
    } catch {
      // non-blocking
    } finally {
      if (!isMockMode) {
        setUser(emptyUser)
        setConversations([])
        setActiveId('')
      }
      setRoute('auth')
      showToast('Signed out of VEZA')
    }
  }

  const handleAccountDeleted = async () => {
    const uid = user.id
    try {
      realtimeService.disconnect()
      apiClient.setCurrentUser(null)
      apiClient.clearInFlightRequests()
      await cryptoService.purgeUserData(uid)
      await searchService.purgeUserDatabase(uid)
      if ('clearUserContext' in messagingService && typeof (messagingService as { clearUserContext?: () => void }).clearUserContext === 'function') {
        (messagingService as { clearUserContext: () => void }).clearUserContext()
      }
      if (typeof window !== 'undefined' && window.localStorage) {
        const toRemove: string[] = []
        for (let i = 0; i < localStorage.length; i++) {
          const k = localStorage.key(i)
          if (k && (k.startsWith('veza_draft_') || k === 'veza_user_id' || k === 'veza_token')) {
            toRemove.push(k)
          }
        }
        toRemove.forEach((k) => localStorage.removeItem(k))
      }
    } catch {
      // non-blocking
    }
    setUser(emptyUser)
    setConversations([])
    setActiveId('')
    setRoute('auth')
    showToast('Account deletion scheduled. Local session and keys cleared.')
  }

  const handleNewChatTrigger = () => {
    const searchInput = document.querySelector<HTMLInputElement>('.sidebar-search-input')
    if (searchInput) {
      searchInput.focus()
      searchInput.select()
    }
    const composeFab = document.querySelector<HTMLButtonElement>('.sidebar-compose-fab')
    if (composeFab) {
      composeFab.click()
    }
  }

  const unreadTotal = conversations.reduce((acc, c) => acc + (c.unread || 0), 0)

  if (isFirstVisitPending) {
    return <FirstVisitLoader onComplete={() => setIsFirstVisitPending(false)} />
  }

  return (
    <div
      data-testid="app-ready"
      className={`app-container ${settings.compactSpacing ? 'compact-layout' : ''} ${
        mobileChatOpen ? 'mobile-chat-active' : ''
      } ${detailsPanelOpen ? 'details-panel-active' : ''}`}
    >
      {/* AUTHENTICATION VIEW */}
      {route === 'auth' && (
        <AuthView
          initialMode="login"
          onSuccess={async () => {
            await refreshAppData()
            setRoute('chats')
            showToast('Welcome to VEZA')
          }}
          onNotice={showToast}
        />
      )}

      {/* MAIN APPLICATION (CHATS, PROFILE & SETTINGS) */}
      {route !== 'auth' && (
        <div className="relative flex flex-col w-full h-full overflow-hidden bg-transparent">
          {/* Global Atmospheric Wave Layer */}
          <div className="fixed inset-0 pointer-events-none z-0 overflow-hidden select-none">
            {settings.chatBackground && settings.chatBackground !== 'default' && /^[a-z0-9_-]{1,32}$/i.test(settings.chatBackground) && (
              <div
                className="absolute inset-0 bg-cover bg-center transition-opacity duration-500 opacity-25"
                style={{ backgroundImage: `url('/assets/wallpapers/${settings.chatBackground}.svg')` }}
              />
            )}
            <RibbonWave opacity={settings.chatBackground === 'default' ? 0.95 : 0.4} />
          </div>

          <div className="workspace-layout relative z-10 flex-1 overflow-hidden">
            {/* 1. Left Slim Navigation Rail */}
            <NavigationRail
              route={route as NavRoute}
              unreadTotal={unreadTotal}
              onRouteChange={openRoute}
            />

            {/* 2. Profile Route View */}
            {route === 'profile' && (
              <Suspense
                fallback={
                  <div className="flex-1 flex flex-col items-center justify-center p-8 bg-transparent text-center">
                    <div className="w-8 h-8 border-2 border-[#C8B89A]/30 border-t-[#C8B89A] rounded-full animate-spin mb-3" />
                    <span className="text-xs font-mono text-[#77736B] tracking-wider uppercase">Loading Profile...</span>
                  </div>
                }
              >
                <ProfileView
                  user={user}
                  onUpdateProfile={handleUpdateProfile}
                  onUpdateAvatar={handleUpdateAvatar}
                  onNavigate={openRoute}
                  onToast={showToast}
                />
              </Suspense>
            )}

            {/* 2.5 Discover Route View */}
            {route === 'discover' && (
              <Suspense
                fallback={
                  <div className="flex-1 flex flex-col items-center justify-center p-8 bg-transparent text-center">
                    <div className="w-8 h-8 border-2 border-[#C8B89A]/30 border-t-[#C8B89A] rounded-full animate-spin mb-3" />
                    <span className="text-xs font-mono text-[#77736B] tracking-wider uppercase">Loading Discover...</span>
                  </div>
                }
              >
                <DiscoverView
                  onSelectConversation={(convId) => {
                    selectConversation(convId)
                  }}
                  onNotice={showToast}
                />
              </Suspense>
            )}

            {/* 3. Chats Route View */}
            {route === 'chats' && (
              <div className="messages-workspace flex-1 flex h-full overflow-hidden">
                {/* Column 2: Conversation Sidebar */}
                <ConversationSidebar
                  conversations={conversations}
                  activeId={activeId}
                  query={searchQuery}
                  filterUnread={filterUnread}
                  onSelect={selectConversation}
                  onSearchChange={setSearchQuery}
                  onToggleUnread={() => setFilterUnread(!filterUnread)}
                  onStartWithUser={handleStartWithUser}
                  onToggleArchive={handleToggleArchive}
                  onConversationCreated={(conv) => {
                    setConversations((prev) => [conv, ...prev])
                    setActiveId(conv.id)
                  }}
                  isMobileChatOpen={mobileChatOpen}
                />

                {/* Column 3: Chat Workspace or Welcome Empty State */}
                {activeConversation ? (
                  <main
                    className={`chat-panel flex-col h-full overflow-hidden relative ${
                      mobileChatOpen ? 'flex flex-1 w-full min-w-0' : 'hidden md:flex md:flex-1 md:min-w-0'
                    }`}
                  >
                    <ChatHeader
                      conversation={{
                        id: activeConversation.id,
                        name: activeConversation.name,
                        initials: activeConversation.initials,
                        color: activeConversation.color,
                        online: activeConversation.online,
                        avatarUrl: activeConversation.avatarUrl,
                        isVerified: activeConversation.isVerified,
                        typing: isTyping,
                        isGroup: activeConversation.isGroup,
                        disappearingDuration: activeConversation.disappearingDuration,
                      }}
                      detailsOpen={detailsPanelOpen}
                      pinnedMessages={activeConversation.pinnedMessages}
                      onBack={() => setMobileChatOpen(false)}
                      onToggleDetails={() => {
                        if (activeConversation.isGroup) {
                          setGroupSettingsOpen(true)
                        } else {
                          setDetailsPanelOpen(!detailsPanelOpen)
                        }
                      }}
                      onSearchChat={() => setSearchQuery(' ')}
                      onSecurityClick={() => openRoute('trust')}
                      onScrollToMessage={handleScrollToMessage}
                      onUnpinMessage={handleUnpinMessage}
                    />

                    {contactKeyChanged && (
                      <KeyChangeWarningBanner
                        contactName={activeConversation.name}
                        onVerifySafetyNumber={() => setVerifySafetyModalOpen(true)}
                        onAcceptKeyChange={handleAcceptKeyChange}
                      />
                    )}

                    <div
                      className="chat-history-scroll flex-1 overflow-y-auto"
                      ref={chatScrollRef}
                      onScroll={handleChatScroll}
                    >
                      <EncryptionNotice />

                      {/* Loading earlier messages indicator */}
                      {isLoadingOlder && (
                        <div className="flex items-center justify-center py-2 text-xs text-muted-foreground gap-2 animate-pulse">
                          <div className="w-3.5 h-3.5 rounded-full border-2 border-primary/30 border-t-primary animate-spin" />
                          <span>Loading earlier messages...</span>
                        </div>
                      )}

                      {/* Network error indicator with retry */}
                      {loadOlderError && (
                        <div className="flex items-center justify-center py-2 text-xs text-destructive gap-2">
                          <span>{loadOlderError}</span>
                          <button
                            type="button"
                            onClick={() => handleLoadOlderMessages(true)}
                            className="underline hover:opacity-80 font-medium cursor-pointer"
                          >
                            Retry
                          </button>
                        </div>
                      )}

                      {/* End of history indicator */}
                      {hasReachedEnd && activeConversation.messages.length >= 50 && (
                        <div className="flex items-center justify-center py-2 text-xs text-muted-foreground/60 select-none">
                          <span>Beginning of conversation</span>
                        </div>
                      )}

                      <DayMarker label="Today" />

                      {activeConversation.messages.length === 0 ? (
                        <EmptyChat name={activeConversation.name} />
                      ) : (
                        <MessageList
                          messages={activeConversation.messages}
                          isTyping={isTyping}
                          isGroup={activeConversation.isGroup}
                          onViewMedia={setActiveMediaPreview}
                          onViewOnceConsumed={(consumedMsg) => {
                            setConversations((prev) =>
                              prev.map((c) => {
                                if (String(c.id) !== String(activeConversation.id)) return c
                                return {
                                  ...c,
                                  messages: c.messages.map((m) =>
                                    String(m.id) === String(consumedMsg.id)
                                      ? {
                                          ...m,
                                          viewOnceConsumed: true,
                                          attachmentDetails: m.attachmentDetails
                                            ? { ...m.attachmentDetails, url: undefined, viewOnceConsumed: true }
                                            : undefined,
                                        }
                                      : m
                                  ),
                                }
                              })
                            )
                          }}
                          onRetry={(failedMsg: Message) => sendMessage(failedMsg.text, failedMsg.id)}
                          onReply={(msg) => setReplyingTo(msg)}
                          onForward={(msg) => {
                            setForwardTargetMessage(msg)
                            setForwardModalOpen(true)
                          }}
                          onEdit={(msg) => {
                            if (msg.isViewOnce || msg.attachmentDetails?.isViewOnce) return
                            setEditingMessage(msg)
                            setDraft(msg.text)
                          }}
                          onDelete={handleDeleteMessage}
                          onReact={handleReact}
                          onPin={handlePinMessage}
                          onUnpin={(msg) => handleUnpinMessage(msg.id)}
                          onScrollToMessage={handleScrollToMessage}
                        />
                      )}
                    </div>

                    <MessageComposer
                      contactName={activeConversation.name}
                      draft={draft}
                      onDraftChange={handleDraftChange}
                      onSend={sendMessage}
                      onAttachFile={handleAttachFile}
                      onAttachImage={handleAttachImage}
                      replyingTo={replyingTo}
                      onCancelReply={() => setReplyingTo(null)}
                      editingMessage={editingMessage}
                      onCancelEdit={() => {
                        setEditingMessage(null)
                        setDraft('')
                      }}
                      onSendVoice={handleSendVoice}
                      onAttachViewOnce={handleAttachViewOnce}
                      uploadProgress={uploadProgress}
                      onCancelUpload={handleCancelUpload}
                      onRetryUpload={handleRetryUpload}
                      disabled={Boolean(activeConversation.isGroup && !isMockMode)}
                      disabledReason="Group end-to-end encrypted messaging is disabled in this release until multi-recipient group key agreement is supported."
                    />
                  </main>
                ) : (
                  <main
                    className={`chat-panel flex-col h-full overflow-hidden relative ${
                      mobileChatOpen ? 'hidden' : 'hidden md:flex md:flex-1 md:min-w-0'
                    }`}
                  >
                    <WelcomeToVeza
                      onNewChat={handleNewChatTrigger}
                      onOpenSettings={() => openRoute('settings')}
                    />
                  </main>
                )}

                {/* Column 4: Collapsible Details Panel */}
                {activeConversation && (
                  <ChatDetailsPanel
                    conversation={{
                      id: activeConversation.id as number,
                      userId: activeConversation.otherUserId,
                      name: activeConversation.name,
                      initials: activeConversation.initials,
                      color: activeConversation.color,
                      online: activeConversation.online,
                      avatarUrl: activeConversation.avatarUrl,
                      isGroup: activeConversation.isGroup,
                    }}
                    currentUserId={user.id}
                    open={detailsPanelOpen}
                    onClose={() => setDetailsPanelOpen(false)}
                    disappearingDuration={activeConversation.disappearingDuration}
                    onSetDisappearingDuration={handleSetDisappearingDuration}
                    onOpenGroupSettings={() => {
                      setDetailsPanelOpen(false)
                      setGroupSettingsOpen(true)
                    }}
                    onViewProfile={() => {
                      if (activeConversation.otherUserId && activeConversation.otherUserId !== user.id) {
                        showToast(`Contact info: @${activeConversation.name}`)
                      } else {
                        openRoute('profile')
                      }
                    }}
                    onViewMedia={() => {
                      const attachMsg = activeConversation.messages.find(
                        (m) =>
                          m.attachment &&
                          m.attachmentDetails?.url &&
                          !m.isViewOnce &&
                          !m.attachmentDetails?.isViewOnce
                      )
                      if (attachMsg?.attachmentDetails?.url) {
                        setActiveMediaPreview({
                          url: attachMsg.attachmentDetails.url,
                          name: attachMsg.attachmentDetails.name ?? attachMsg.text,
                          size: attachMsg.attachmentDetails.size,
                          mimeType: attachMsg.attachmentDetails.mimeType,
                          type: attachMsg.attachmentDetails.mimeType?.startsWith('video/') ? 'video' : 'image',
                        })
                      } else {
                        showToast('No shared media found in this conversation')
                      }
                    }}
                    onNotice={showToast}
                  />
                )}
              </div>
            )}

            {/* 4. Settings Route View */}
            {route === 'settings' && (
              <Suspense
                fallback={
                  <div className="flex-1 flex flex-col items-center justify-center p-8 bg-transparent text-center">
                    <div className="w-8 h-8 border-2 border-[#C8B89A]/30 border-t-[#C8B89A] rounded-full animate-spin mb-3" />
                    <span className="text-xs font-mono text-[#77736B] tracking-wider uppercase">Loading Settings...</span>
                  </div>
                }
              >
                <SettingsView
                  user={user}
                  settings={settings}
                  onUpdateSettings={handleUpdateSettings}
                  onUpdateProfile={handleUpdateProfile}
                  onUpdateAvatar={handleUpdateAvatar}
                  onSignOut={handleSignOut}
                  onAccountDeleted={handleAccountDeleted}
                  onNotice={showToast}
                  onSectionChange={setSettingsSection}
                />
              </Suspense>
            )}

            {/* 5. Trust Center Route View */}
            {route === 'trust' && (
              <Suspense
                fallback={
                  <div className="flex-1 flex flex-col items-center justify-center p-8 bg-transparent text-center">
                    <div className="w-8 h-8 border-2 border-[#C8B89A]/30 border-t-[#C8B89A] rounded-full animate-spin mb-3" />
                    <span className="text-xs font-mono text-[#77736B] tracking-wider uppercase">Loading Trust Center...</span>
                  </div>
                }
              >
                <TrustCenterView
                  onBack={() => setRoute('chats')}
                  onOpenSafetyModal={() => setVerifySafetyModalOpen(true)}
                  onNavigateToSettings={(sec) => {
                    setSettingsSection(sec)
                    openRoute('settings')
                  }}
                />
              </Suspense>
            )}
          </div>

          {/* Mobile Bottom Navigation Bar - docked at bottom of screen outside workspace layout */}
          {!(route === 'chats' && mobileChatOpen) &&
            !(route === 'settings' && settingsSection !== 'overview') && (
              <MobileBottomNav
                route={route as NavRoute}
                unreadTotal={unreadTotal}
                onRouteChange={openRoute}
              />
            )}
        </div>
      )}

      {/* Global Toast Banner */}
      {notice && <Toast message={notice} />}

      {/* Media Viewer Lightbox */}
      <MediaViewer
        media={activeMediaPreview}
        onClose={() => {
          if (activeMediaPreview?.isViewOnce && activeMediaPreview.url.startsWith('blob:')) {
            URL.revokeObjectURL(activeMediaPreview.url)
          }
          setActiveMediaPreview(null)
        }}
      />

      {/* Identity Key Recovery Modal */}
      <IdentityRecoveryModal
        isOpen={identityRecoveryNeeded}
        userEmail={user.email}
        onSuccess={() => {
          setIdentityRecoveryNeeded(false)
          refreshAppData()
        }}
        onSignOut={handleSignOut}
      />

      {/* Safety Number Verification Modal */}
      {activeConversation && (
        <VerifySafetyNumberModal
          isOpen={verifySafetyModalOpen}
          onClose={() => setVerifySafetyModalOpen(false)}
          currentUserId={user.id}
          contactId={activeConversation.otherUserId || String(activeConversation.id)}
          contactName={activeConversation.name}
          onNotice={showToast}
        />
      )}

      {/* Forward Message Modal */}
      <ForwardModal
        isOpen={forwardModalOpen}
        message={forwardTargetMessage}
        conversations={conversations}
        onClose={() => setForwardModalOpen(false)}
        onForwardSuccess={(targetConvId) => {
          setActiveId(targetConvId)
          showToast('Message forwarded')
        }}
      />

      {/* Group Settings Modal */}
      {activeConversation && activeConversation.isGroup && (
        <GroupSettingsModal
          isOpen={groupSettingsOpen}
          conversation={activeConversation}
          onClose={() => setGroupSettingsOpen(false)}
          onUpdated={(updated) => {
            setConversations((prev) =>
              prev.map((c) =>
                String(c.id) === String(updated.id)
                  ? {
                      ...c,
                      ...updated,
                      messages: updated.messages.length > 0 ? updated.messages : c.messages,
                      preview: updated.preview || c.preview,
                      time: updated.time || c.time,
                    }
                  : c
              )
            )
            showToast('Group updated')
          }}
          onLeft={() => {
            setGroupSettingsOpen(false)
            setConversations((prev) => prev.filter((c) => String(c.id) !== String(activeConversation.id)))
            setActiveId('')
            setMobileChatOpen(false)
            showToast('You left the group')
          }}
          onNotice={showToast}
        />
      )}
    </div>
  )
}

export default App
