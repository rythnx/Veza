import { useState, useEffect, useRef, type CSSProperties } from 'react'
import {
  Search,
  X,
  UserPlus,
  Edit3,
  Bookmark,
  MoreVertical,
  Archive,
  ArchiveRestore,
  Users,
  Check,
  Plus,
  ImageIcon,
  Video,
  Mic,
  FileText,
  Link,
  Pin,
} from 'lucide-react'
import { BrandMark } from '../../components/ui/BrandMark'
import { Avatar } from '../../components/ui/Avatar'
import { EmptyState } from '../../components/ui/EmptyState'
import { VerifiedBadge } from '../../components/ui/VerifiedBadge'
import { Dialog } from '../../components/ui/Dialog'
import { CreateGroupModal } from './CreateGroupModal'
import { usersService, messagingService } from '../../services/serviceRegistry'
import { searchService, type SearchMediaType } from '../../services/search/searchService'
import type { UserProfile } from '../../services/users/usersService'
import type { Conversation, ChatFolder, Message } from '../../types/models'

export type ConversationItemData = Conversation

export interface ConversationSidebarProps {
  conversations: ConversationItemData[]
  activeId: number | string
  query: string
  filterUnread: boolean
  onSelect: (id: number | string) => void
  onSearchChange: (value: string) => void
  onToggleUnread: () => void
  onStartWithUser?: (user: UserProfile) => void
  onToggleArchive?: (convId: number | string, archived: boolean) => void
  onConversationCreated?: (conv: Conversation) => void
  isMobileChatOpen?: boolean
  style?: CSSProperties
}

export function ConversationSidebar({
  conversations,
  activeId,
  query,
  filterUnread,
  onSelect,
  onSearchChange,
  onToggleUnread,
  onStartWithUser,
  onToggleArchive,
  onConversationCreated,
  isMobileChatOpen = false,
  style,
}: ConversationSidebarProps) {
  const [foundUsers, setFoundUsers] = useState<UserProfile[]>([])
  const [isSearchingUsers, setIsSearchingUsers] = useState(false)
  const [searchError, setSearchError] = useState<string | null>(null)

  // Direct chat modal
  const [newChatModalOpen, setNewChatModalOpen] = useState(false)
  const [modalSearchQuery, setModalSearchQuery] = useState('')
  const [modalFoundUsers, setModalFoundUsers] = useState<UserProfile[]>([])
  const [modalSearching, setModalSearching] = useState(false)

  // Group chat modal
  const [newGroupModalOpen, setNewGroupModalOpen] = useState(() => {
    if (typeof window !== 'undefined') {
      return new URLSearchParams(window.location.search).has('create_group')
    }
    return false
  })

  // Folder state
  const [folders, setFolders] = useState<ChatFolder[]>([])
  const [activeFolder, setActiveFolder] = useState<string>('all') // 'all' | 'unread' | 'archived' | folderId
  const [folderModalOpen, setFolderModalOpen] = useState(() => {
    if (typeof window !== 'undefined') {
      return new URLSearchParams(window.location.search).has('manage_folders')
    }
    return false
  })
  const [editingFolderId, setEditingFolderId] = useState<string | null>(null)
  const [folderName, setFolderName] = useState('')
  const [folderSelectedConvs, setFolderSelectedConvs] = useState<string[]>([])
  const [folderError, setFolderError] = useState<string | null>(null)
  const [folderSaving, setFolderSaving] = useState(false)

  // Search filter
  const [searchFilter, setSearchFilter] = useState<SearchMediaType>('all')
  const [matchingMessages, setMatchingMessages] = useState<Message[]>([])

  // Context menu on conversation item
  const [contextMenuConvId, setContextMenuConvId] = useState<string | number | null>(null)

  // Close context menu on outside click or Escape
  useEffect(() => {
    if (!contextMenuConvId) return
    const handleDismiss = (e: Event) => {
      if (e instanceof KeyboardEvent) {
        if (e.key === 'Escape') setContextMenuConvId(null)
        return
      }
      if (e.target instanceof Element && e.target.closest('[data-conv-menu]')) {
        return
      }
      setContextMenuConvId(null)
    }
    window.addEventListener('pointerdown', handleDismiss)
    window.addEventListener('keydown', handleDismiss)
    return () => {
      window.removeEventListener('pointerdown', handleDismiss)
      window.removeEventListener('keydown', handleDismiss)
    }
  }, [contextMenuConvId])

  const searchInputRef = useRef<HTMLInputElement>(null)

  // Load custom folders
  useEffect(() => {
    let mounted = true
    messagingService
      .getFolders()
      .then((f) => {
        if (mounted) setFolders(f || [])
      })
      .catch((e) => console.warn('Failed to load folders:', e))
    return () => {
      mounted = false
    }
  }, [])

  // Debounced user search for Direct Message modal
  useEffect(() => {
    let cancelled = false
    const timer = setTimeout(async () => {
      const target = modalSearchQuery.trim().replace(/^@/, '')
      if (target.length < 2) {
        if (!cancelled) {
          setModalFoundUsers([])
          setModalSearching(false)
        }
        return
      }
      if (!cancelled) setModalSearching(true)
      try {
        const results = await usersService.searchUsers(target, 10)
        if (!cancelled) setModalFoundUsers(results)
      } catch {
        if (!cancelled) setModalFoundUsers([])
      } finally {
        if (!cancelled) setModalSearching(false)
      }
    }, 250)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [modalSearchQuery])

  // Keyboard shortcut: Cmd+K / Ctrl+K
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault()
        searchInputRef.current?.focus()
        searchInputRef.current?.select()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [])

  // Debounced user discovery search in sidebar
  useEffect(() => {
    let cancelled = false
    const timer = setTimeout(async () => {
      const cleanQuery = query.trim()
      const target = cleanQuery.replace(/^@/, '')
      if (target.length < 2) {
        if (!cancelled) {
          setFoundUsers([])
          setSearchError(null)
          setMatchingMessages([])
          setIsSearchingUsers(false)
        }
        return
      }

      if (!cancelled) {
        setIsSearchingUsers(true)
        setSearchError(null)
      }

      try {
        const [results, msgs] = await Promise.all([
          usersService.searchUsers(target, 10),
          searchService.search(cleanQuery, { mediaType: searchFilter }).catch(() => []),
        ])
        if (!cancelled) {
          setFoundUsers(results)
          setMatchingMessages(msgs)
        }
      } catch (err: unknown) {
        console.error('User search failed:', err)
        if (!cancelled) {
          setSearchError('Search failed. Please check connection.')
          setFoundUsers([])
        }
      } finally {
        if (!cancelled) setIsSearchingUsers(false)
      }
    }, 280)

    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [query, searchFilter])

  // Filter conversations according to activeFolder
  const filteredConversations = conversations.filter((c) => {
    if (activeFolder === 'archived') {
      return Boolean(c.isArchived)
    }

    // All non-archived tabs
    if (c.isArchived) return false

    if (activeFolder === 'unread') {
      return Boolean(c.unread)
    }

    if (activeFolder === 'personal') {
      return !c.isGroup && c.name !== 'Saved Messages'
    }

    if (activeFolder === 'work') {
      return c.isGroup || c.name.toLowerCase().includes('team') || c.name.toLowerCase().includes('project')
    }

    if (activeFolder === 'all') {
      return true
    }

    // Custom folder match
    const customF = folders.find((f) => f.id === activeFolder)
    if (customF) {
      return customF.conversationIds.includes(String(c.id))
    }

    return true
  })

  // Visible conversations after text filter
  const visible = filteredConversations.filter((c) => {
    if (!query.trim()) return true
    const q = query.toLowerCase()
    return c.name.toLowerCase().includes(q) || c.preview.toLowerCase().includes(q)
  })

  // Folder save handler
  const handleSaveFolder = async () => {
    const cleanName = folderName.trim()
    if (!cleanName) {
      setFolderError('Please enter a folder name.')
      return
    }
    if (cleanName.length > 50) {
      setFolderError('Folder name must be 50 characters or fewer.')
      return
    }
    setFolderSaving(true)
    setFolderError(null)
    try {
      if (editingFolderId) {
        const updated = await messagingService.updateFolder(
          editingFolderId,
          cleanName,
          'folder',
          folderSelectedConvs
        )
        setFolders((prev) => prev.map((f) => (f.id === updated.id ? updated : f)))
      } else {
        const created = await messagingService.createFolder(
          cleanName,
          'folder',
          folderSelectedConvs
        )
        setFolders((prev) => [...prev, created])
      }
      setFolderModalOpen(false)
      setFolderName('')
      setFolderSelectedConvs([])
      setEditingFolderId(null)
    } catch (e) {
      console.error('Failed to save folder:', e)
      setFolderError(e instanceof Error ? e.message : 'Failed to save folder.')
    } finally {
      setFolderSaving(false)
    }
  }

  const handleDeleteFolder = async (id: string): Promise<boolean> => {
    setFolderSaving(true)
    setFolderError(null)
    try {
      await messagingService.deleteFolder(id)
      setFolders((prev) => prev.filter((f) => f.id !== id))
      if (activeFolder === id) setActiveFolder('all')
      return true
    } catch (e) {
      console.error('Failed to delete folder:', e)
      setFolderError(e instanceof Error ? e.message : 'Failed to delete folder.')
      return false
    } finally {
      setFolderSaving(false)
    }
  }

  return (
    <div
      className={`conversation-sidebar relative h-full flex-col bg-[rgba(18,13,18,0.78)] backdrop-blur-2xl border-r border-[rgba(200,184,154,0.14)] shrink-0 select-none overflow-hidden ${
        isMobileChatOpen
          ? 'hidden md:flex md:w-[320px] md:min-w-[320px] md:max-w-[360px]'
          : 'flex w-full md:w-[320px] md:min-w-[320px] md:max-w-[360px]'
      }`}
      style={style}
    >
      {/* Header Matching Official Reference: v VEZA brand on left, Add Contact & Edit icons on right */}
      <div className="p-3.5 md:p-4 pb-2.5 flex flex-col gap-3 border-b border-[rgba(200,184,154,0.1)]">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <BrandMark size={20} showWordmark={true} />
          </div>

          <div className="flex items-center gap-1">
            {/* New Contact / Group Button */}
            <button
              type="button"
              onClick={() => setNewGroupModalOpen(true)}
              className="p-1.5 rounded-xl text-[#8E867E] hover:text-[#F5EFEB] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
              title="New Group Chat"
            >
              <UserPlus size={18} strokeWidth={1.8} />
            </button>

            {/* New Direct Chat Button */}
            <button
              type="button"
              onClick={() => setNewChatModalOpen(true)}
              className="p-1.5 rounded-xl text-[#8E867E] hover:text-[#F5EFEB] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
              title="New Direct Message"
            >
              <Edit3 size={18} strokeWidth={1.8} />
            </button>
          </div>
        </div>

        {/* Search Bar */}
        <div className="relative flex items-center">
          <Search size={15} className="absolute left-3.5 text-[#77736B] pointer-events-none" />
          <input
            ref={searchInputRef}
            className="sidebar-search-input w-full pl-9 pr-12 py-2 rounded-xl bg-[rgba(24,22,19,0.7)] backdrop-blur-md border border-[rgba(200,184,154,0.14)] text-sm text-[#F2EFE8] placeholder-[#77736B] focus:border-[#C8B89A] focus:outline-none transition-colors"
            aria-label="Search messages or users"
            placeholder="Search messages or @username"
            value={query}
            onChange={(e) => onSearchChange(e.target.value)}
          />
          {query ? (
            <button
              type="button"
              className="absolute right-3 p-1 rounded hover:text-[#F2EFE8] text-[#77736B]"
              aria-label="Clear search"
              onClick={() => onSearchChange('')}
            >
              <X size={14} />
            </button>
          ) : (
            <kbd className="absolute right-3 px-1.5 py-0.5 rounded text-[10px] font-mono text-[#77736B] bg-[#24221E] border border-[rgba(200,184,154,0.14)]">
              ⌘K
            </kbd>
          )}
        </div>

        {/* Advanced Search Media Filter Pills (shown when query exists) */}
        {query.trim() && (
          <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar scrollbar-none pb-1 text-[11px] font-medium text-[#827E76]">
            {[
              { id: 'all', label: 'All', icon: Search },
              { id: 'photos', label: 'Photos', icon: ImageIcon },
              { id: 'videos', label: 'Videos', icon: Video },
              { id: 'audio', label: 'Audio', icon: Mic },
              { id: 'documents', label: 'Docs', icon: FileText },
              { id: 'links', label: 'Links', icon: Link },
              { id: 'pinned', label: 'Pinned', icon: Pin },
            ].map((f) => {
              const Icon = f.icon
              const isSelected = searchFilter === f.id
              return (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setSearchFilter(f.id as SearchMediaType)}
                  className={`flex items-center gap-1 px-2.5 py-1 rounded-full whitespace-nowrap transition-all ${
                    isSelected
                      ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.32)] font-semibold shadow-sm'
                      : 'bg-[rgba(24,20,16,0.6)] text-[#827E76] hover:text-[#F2EFE8] border border-[rgba(200,184,154,0.1)]'
                  }`}
                >
                  <Icon size={11} />
                  <span>{f.label}</span>
                </button>
              )
            })}
          </div>
        )}

        {/* Folder Pills Bar (shown when no active query) - with zero native scrollbar clutter */}
        {!query.trim() && (
          <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar scrollbar-none pb-1 text-xs select-none">
            {/* 1. All */}
            <button
              type="button"
              className={`px-3 py-1 rounded-full whitespace-nowrap transition-all ${
                activeFolder === 'all'
                  ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.32)] font-medium shadow-sm'
                  : 'text-[#9C978E] hover:text-[#F2EFE8] border border-[rgba(200,184,154,0.14)]'
              }`}
              onClick={() => {
                setActiveFolder('all')
                if (filterUnread) onToggleUnread()
              }}
            >
              All
            </button>

            {/* 2. Unread */}
            <button
              type="button"
              className={`px-3 py-1 rounded-full whitespace-nowrap transition-all flex items-center gap-1.5 ${
                activeFolder === 'unread'
                  ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.32)] font-medium shadow-sm'
                  : 'text-[#9C978E] hover:text-[#F2EFE8] border border-[rgba(200,184,154,0.14)]'
              }`}
              onClick={() => {
                setActiveFolder('unread')
                if (!filterUnread) onToggleUnread()
              }}
            >
              <span>Unread</span>
              {conversations.some((c) => Boolean(c.unread)) && (
                <span className="w-1.5 h-1.5 rounded-full bg-[#DEC9B2]" />
              )}
            </button>

            {/* 3. Personal */}
            <button
              type="button"
              className={`px-3 py-1 rounded-full whitespace-nowrap transition-all ${
                activeFolder === 'personal'
                  ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.32)] font-medium shadow-sm'
                  : 'text-[#9C978E] hover:text-[#F2EFE8] border border-[rgba(200,184,154,0.14)]'
              }`}
              onClick={() => setActiveFolder('personal')}
            >
              Personal
            </button>

            {/* 4. Work */}
            <button
              type="button"
              className={`px-3 py-1 rounded-full whitespace-nowrap transition-all ${
                activeFolder === 'work'
                  ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.32)] font-medium shadow-sm'
                  : 'text-[#9C978E] hover:text-[#F2EFE8] border border-[rgba(200,184,154,0.14)]'
              }`}
              onClick={() => setActiveFolder('work')}
            >
              Work
            </button>

            {/* 5. Friends */}
            <button
              type="button"
              className={`px-3 py-1 rounded-full whitespace-nowrap transition-all ${
                activeFolder === 'friends'
                  ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.32)] font-medium shadow-sm'
                  : 'text-[#9C978E] hover:text-[#F2EFE8] border border-[rgba(200,184,154,0.14)]'
              }`}
              onClick={() => setActiveFolder('friends')}
            >
              Friends
            </button>

            {/* Custom Folders */}
            {folders.map((f) => (
              <button
                key={f.id}
                type="button"
                className={`px-3 py-1 rounded-full whitespace-nowrap transition-all ${
                  activeFolder === f.id
                    ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.32)] font-medium shadow-sm'
                    : 'text-[#9C978E] hover:text-[#F2EFE8] border border-[rgba(200,184,154,0.14)]'
                }`}
                onClick={() => setActiveFolder(f.id)}
              >
                {f.name}
              </button>
            ))}

            {/* Archived Tab with Box Icon */}
            <button
              type="button"
              className={`px-2.5 py-1 rounded-full whitespace-nowrap transition-all flex items-center gap-1.5 ${
                activeFolder === 'archived'
                  ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.32)] font-medium shadow-sm'
                  : 'text-[#9C978E] hover:text-[#F2EFE8] border border-[rgba(200,184,154,0.14)]'
              }`}
              onClick={() => setActiveFolder('archived')}
              title="Archived conversations"
            >
              <Archive size={12} strokeWidth={1.8} />
              <span>Archived</span>
            </button>

            {/* Add Custom Folder Button */}
            <button
              type="button"
              onClick={() => {
                setEditingFolderId(null)
                setFolderName('')
                setFolderSelectedConvs([])
                setFolderError(null)
                setFolderModalOpen(true)
              }}
              className="p-1 rounded-full text-[#77736B] hover:text-[#F2EFE8] border border-[rgba(200,184,154,0.14)]"
              title="New folder"
            >
              <Plus size={13} />
            </button>
          </div>
        )}
      </div>

      {/* Conversation List */}
      <div className="conversation-list flex-1 overflow-y-auto px-2 py-1 space-y-1 pb-24 md:pb-2" role="list">
        {visible.length > 0 && (
          <>
            {visible.map((conversation) => {
              const isSelected = Boolean(activeId) && String(activeId) === String(conversation.id)
              const isSavedMessages = conversation.name === 'Saved Messages'

              return (
                <div
                  key={conversation.id}
                  className="relative group/conv"
                  onContextMenu={(e) => {
                    e.preventDefault()
                    setContextMenuConvId(conversation.id)
                  }}
                >
                  <button
                    type="button"
                    role="listitem"
                    className={`w-full flex items-center gap-3 p-3 rounded-2xl transition-all text-left ${
                      isSelected
                        ? 'bg-[rgba(34,26,24,0.65)] text-[#F2EFE8] border border-[rgba(200,184,154,0.32)] shadow-sm'
                        : 'hover:bg-[rgba(200,184,154,0.06)] text-[#B0ACA3] border border-transparent'
                    }`}
                    onClick={() => onSelect(conversation.id)}
                  >
                    {isSavedMessages ? (
                      <div className="w-11 h-11 rounded-full bg-[#1E1C1A] border border-[#C8B89A]/40 flex items-center justify-center text-[#DEC9B2] shrink-0">
                        <Bookmark size={20} />
                      </div>
                    ) : conversation.isGroup ? (
                      <div className="w-11 h-11 rounded-full bg-[rgba(200,184,154,0.14)] border border-[rgba(200,184,154,0.25)] flex items-center justify-center text-[#DEC9B2] shrink-0 font-medium">
                        <Users size={20} />
                      </div>
                    ) : (
                      <Avatar
                        name={conversation.name}
                        initials={conversation.initials}
                        avatarUrl={conversation.avatarUrl}
                        color={conversation.color}
                        online={conversation.online}
                        size="md"
                      />
                    )}

                    <div className="flex-1 min-w-0">
                      <div className="flex items-center justify-between gap-1 mb-0.5">
                        <div className="flex items-center gap-1.5 truncate">
                          <span className="text-sm font-medium text-[#F2EFE8] truncate">
                            {conversation.name}
                          </span>
                          {conversation.name === 'VEZA' && <VerifiedBadge size={14} />}
                        </div>
                        <time className="text-[11px] text-[#77736B] shrink-0 font-mono">
                          {conversation.time}
                        </time>
                      </div>

                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs text-[#827E76] truncate">
                          {conversation.preview}
                        </span>
                        {Boolean(conversation.unread) && (
                          <span className="inline-flex items-center justify-center min-w-[18px] h-[18px] px-1.5 rounded-full bg-[#DEC9B2] text-[#14110E] text-[10px] font-bold shrink-0">
                            {conversation.unread}
                          </span>
                        )}
                      </div>
                    </div>
                  </button>

                  {/* Context menu button on hover */}
                  <div data-conv-menu="true" className="contents">
                    <div className="absolute right-2 top-2 hidden group-hover/conv:flex items-center z-10">
                      <button
                        type="button"
                        aria-label={`Conversation actions for ${conversation.name}`}
                        onClick={() => setContextMenuConvId(contextMenuConvId === conversation.id ? null : conversation.id)}
                        className="p-1 rounded-lg bg-[rgba(24,20,16,0.8)] text-[#827E76] hover:text-[#F2EFE8]"
                      >
                        <MoreVertical size={13} />
                      </button>
                    </div>

                    {/* Context Popover for Archive / Unarchive */}
                    {contextMenuConvId === conversation.id && (
                      <div className="absolute right-4 top-8 p-1.5 rounded-2xl bg-[rgba(24,20,16,0.95)] backdrop-blur-2xl border border-[rgba(200,184,154,0.2)] shadow-2xl z-30 min-w-[150px] text-xs">
                        {onToggleArchive && (
                          <button
                            type="button"
                            onClick={() => {
                              onToggleArchive(conversation.id, !conversation.isArchived)
                              setContextMenuConvId(null)
                            }}
                            className="w-full flex items-center gap-2 px-3 py-2 rounded-xl text-left text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
                          >
                            {conversation.isArchived ? (
                              <>
                                <ArchiveRestore size={13} className="text-[#DEC9B2]" />
                                <span>Unarchive chat</span>
                              </>
                            ) : (
                              <>
                                <Archive size={13} className="text-[#DEC9B2]" />
                                <span>Archive chat</span>
                              </>
                            )}
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              )
            })}
          </>
        )}

        {/* Local Full-Text Search Matches Snippets */}
        {query.trim() && matchingMessages.length > 0 && (
          <div className="mt-3 pt-2 border-t border-[rgba(200,184,154,0.1)]">
            <div className="px-3 py-1.5 text-[11px] font-medium tracking-wider text-[#DEC9B2] uppercase font-mono">
              Matching Messages ({matchingMessages.length})
            </div>
            {matchingMessages.slice(0, 10).map((m) => (
              <button
                key={m.id}
                type="button"
                className="w-full p-2.5 rounded-xl hover:bg-[rgba(200,184,154,0.08)] text-left text-xs text-[#B0ACA3] transition-colors"
                onClick={() => m.conversationId && onSelect(m.conversationId)}
              >
                <div className="flex items-center justify-between text-[10px] text-[#77736B] mb-0.5">
                  <span>{m.mine ? 'You' : 'Contact'}</span>
                  <span>{m.time}</span>
                </div>
                <div className="text-[#F2EFE8] line-clamp-2">{m.text}</div>
              </button>
            ))}
          </div>
        )}

        {/* Directory user search in-line */}
        {query.trim() && (
          <div className="mt-2">
            <div className="px-3 py-1.5 text-[11px] font-medium tracking-wider text-[#77736B] uppercase font-mono flex items-center justify-between">
              <span>VEZA Directory</span>
              {isSearchingUsers && <span className="text-[10px] text-[#DEC9B2]">Searching...</span>}
            </div>

            {searchError && (
              <div className="px-3 py-2 text-xs text-[#FF453A]">
                {searchError}
              </div>
            )}

            {foundUsers.map((u) => (
              <button
                key={u.id}
                type="button"
                role="listitem"
                className="w-full flex items-center gap-3 p-3 rounded-xl hover:bg-[#1A1917] transition-all text-left"
                onClick={() => onStartWithUser && onStartWithUser(u)}
                title={`Start conversation with ${u.display_name}`}
              >
                <Avatar
                  name={u.display_name}
                  initials={u.display_name.slice(0, 2).toUpperCase()}
                  avatarUrl={u.avatar_url || undefined}
                  color="champagne"
                  size="md"
                />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-medium text-[#F2EFE8] truncate">
                      {u.display_name}
                    </span>
                    <span className="flex items-center gap-1 text-xs text-[#DEC9B2]">
                      <UserPlus size={13} />
                      <span>Chat</span>
                    </span>
                  </div>
                  <div className="text-xs text-[#77736B] truncate">
                    @{u.username}{u.tagline ? ` · ${u.tagline}` : ''}
                  </div>
                </div>
              </button>
            ))}

            {!isSearchingUsers && foundUsers.length === 0 && visible.length === 0 && matchingMessages.length === 0 && (
              <EmptyState title="No conversations or users found" />
            )}
          </div>
        )}

        {visible.length === 0 && !query.trim() && (
          <div className="p-8 text-center text-xs text-[#77736B]">
            {activeFolder === 'archived' ? 'No archived conversations' : 'No conversations in this folder'}
          </div>
        )}
      </div>


      {/* Group Chat Creation Modal */}
      <CreateGroupModal
        isOpen={newGroupModalOpen}
        onClose={() => setNewGroupModalOpen(false)}
        onCreated={(newGroup) => {
          if (onConversationCreated) {
            onConversationCreated(newGroup)
          }
          onSelect(newGroup.id)
        }}
      />

      {/* Custom Folder Management Modal */}
      <Dialog
        isOpen={folderModalOpen}
        onClose={() => {
          setFolderError(null)
          setFolderModalOpen(false)
        }}
        title={editingFolderId ? 'Edit Chat Folder' : 'New Chat Folder'}
      >
        <div className="flex flex-col gap-4 p-1">
          <div>
            <label htmlFor="folder-name-input" className="text-xs text-[#77736B] block mb-1">Folder Name</label>
            <input
              id="folder-name-input"
              type="text"
              maxLength={50}
              placeholder="e.g. Work, Projects, VIPs..."
              value={folderName}
              onChange={(e) => {
                setFolderName(e.target.value)
                if (folderError) setFolderError(null)
              }}
              className="w-full px-3 py-2 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.14)] text-sm text-[#F2EFE8] focus:border-[#C8B89A] focus:outline-none"
            />
          </div>

          {folderError && (
            <div className="p-2.5 rounded-xl bg-red-950/40 border border-red-800/40 text-xs text-red-300" role="alert">
              {folderError}
            </div>
          )}

          <div>
            <span className="text-xs text-[#77736B] block mb-1.5">Include Conversations</span>
            <div className="max-h-48 overflow-y-auto space-y-1 pr-1">
              {conversations.map((c) => {
                const cid = String(c.id)
                const isSelected = folderSelectedConvs.includes(cid)
                return (
                  <button
                    key={c.id}
                    type="button"
                    aria-pressed={isSelected}
                    onClick={() => {
                      setFolderSelectedConvs((prev) =>
                        isSelected ? prev.filter((id) => id !== cid) : [...prev, cid]
                      )
                    }}
                    className={`w-full flex items-center justify-between p-2 rounded-xl transition-all ${
                      isSelected
                        ? 'bg-[rgba(200,184,154,0.18)] text-[#F2EFE8]'
                        : 'hover:bg-[rgba(200,184,154,0.06)] text-[#B0ACA3]'
                    }`}
                  >
                    <div className="flex items-center gap-2 text-xs">
                      <Avatar name={c.name} initials={c.initials} size="sm" />
                      <span>{c.name}</span>
                    </div>
                    <div
                      className={`w-4 h-4 rounded-md border flex items-center justify-center ${
                        isSelected
                          ? 'bg-[#DEC9B2] border-[#DEC9B2] text-[#14110E]'
                          : 'border-[rgba(200,184,154,0.3)]'
                      }`}
                    >
                      {isSelected && <Check size={11} strokeWidth={3} />}
                    </div>
                  </button>
                )
              })}
            </div>
          </div>

          <div className="flex items-center justify-between pt-2 border-t border-[rgba(200,184,154,0.1)]">
            {editingFolderId ? (
              <button
                type="button"
                disabled={folderSaving}
                onClick={async () => {
                  const ok = await handleDeleteFolder(editingFolderId)
                  if (ok) {
                    setFolderModalOpen(false)
                    setEditingFolderId(null)
                  }
                }}
                className="text-xs text-[#FF453A] hover:underline disabled:opacity-40"
              >
                Delete Folder
              </button>
            ) : <div />}
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={folderSaving}
                onClick={() => {
                  setFolderError(null)
                  setFolderModalOpen(false)
                }}
                className="px-3 py-1.5 rounded-xl text-xs text-[#827E76] hover:text-[#F2EFE8] disabled:opacity-40"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={folderSaving || !folderName.trim()}
                onClick={handleSaveFolder}
                className="px-4 py-1.5 rounded-xl text-xs font-semibold text-[#14110E] bg-[#DEC9B2] hover:bg-[#EAD8C3] disabled:opacity-40"
              >
                {folderSaving ? 'Saving...' : 'Save'}
              </button>
            </div>
          </div>
        </div>
      </Dialog>

      {/* New Direct Message Modal */}
      <Dialog
        isOpen={newChatModalOpen}
        onClose={() => setNewChatModalOpen(false)}
        title="New Direct Message"
      >
        <div className="flex flex-col gap-3 p-1">
          <input
            type="text"
            placeholder="Search username or name..."
            value={modalSearchQuery}
            onChange={(e) => setModalSearchQuery(e.target.value)}
            className="w-full px-3 py-2 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.14)] text-sm text-[#F2EFE8] focus:border-[#C8B89A] focus:outline-none"
          />
          <div className="max-h-56 overflow-y-auto space-y-1 pr-1">
            {modalSearching ? (
              <div className="text-center py-4 text-xs text-[#77736B]">Searching users...</div>
            ) : modalFoundUsers.length === 0 ? (
              <div className="text-center py-4 text-xs text-[#77736B]">
                {modalSearchQuery.trim() ? 'No users found' : 'Type to search directory'}
              </div>
            ) : (
              modalFoundUsers.map((u) => (
                <button
                  key={u.id}
                  type="button"
                  onClick={() => {
                    setNewChatModalOpen(false)
                    if (onStartWithUser) onStartWithUser(u)
                  }}
                  className="w-full flex items-center gap-2.5 p-2 rounded-xl hover:bg-[rgba(200,184,154,0.08)] text-left transition-colors"
                >
                  <Avatar name={u.display_name} initials={u.display_name.slice(0, 2).toUpperCase()} size="sm" />
                  <div className="flex flex-col min-w-0">
                    <span className="text-xs font-medium text-[#F2EFE8] truncate">{u.display_name}</span>
                    <span className="text-[10px] text-[#77736B]">@{u.username}</span>
                  </div>
                </button>
              ))
            )}
          </div>
        </div>
      </Dialog>
    </div>
  )
}
export default ConversationSidebar
