import React, { useState, useEffect } from 'react'
import { Users, Search, X, Check, Globe, Lock } from 'lucide-react'
import { Dialog } from '../../components/ui/Dialog'
import { Button } from '../../components/ui/Button'
import { TextField } from '../../components/ui/TextField'
import { Avatar } from '../../components/ui/Avatar'
import { messagingService, usersService } from '../../services/serviceRegistry'
import type { UserProfile } from '../../services/users/usersService'
import type { Conversation } from '../../types/models'

export interface CreateGroupModalProps {
  isOpen: boolean
  onClose: () => void
  onCreated: (conversation: Conversation) => void
  onNotice?: (msg: string) => void
}

export const CreateGroupModal: React.FC<CreateGroupModalProps> = (props) => {
  if (!props.isOpen) return null
  return <CreateGroupModalContent {...props} />
}

const CreateGroupModalContent: React.FC<CreateGroupModalProps> = ({
  onClose,
  onCreated,
  onNotice,
}) => {
  const hasCreateGroupParam =
    typeof window !== 'undefined' && new URLSearchParams(window.location.search).has('create_group')
  const [title, setTitle] = useState(hasCreateGroupParam ? 'VEZA Protocol Guild' : '')
  const [description, setDescription] = useState(
    hasCreateGroupParam
      ? 'Research and engineering guild for zero-knowledge proofs and secure messaging protocols.'
      : ''
  )
  const [isPublic, setIsPublic] = useState(hasCreateGroupParam)
  const [searchQuery, setSearchQuery] = useState('')
  const [searchResults, setSearchResults] = useState<UserProfile[]>([])
  const [selectedUsers, setSelectedUsers] = useState<Map<string, UserProfile>>(new Map())
  const [searching, setSearching] = useState(false)
  const [creating, setCreating] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    if (!searchQuery.trim()) {
      usersService.searchUsers('').then((users) => {
        if (!cancelled && users && users.length > 0) {
          setSearchResults(users)
        }
      }).catch(() => {})
      return () => {
        cancelled = true
      }
    }

    const timer = setTimeout(async () => {
      setSearching(true)
      try {
        const results = await usersService.searchUsers(searchQuery.trim())
        if (!cancelled) {
          setSearchResults(results || [])
        }
      } catch (err) {
        console.error('Failed to search users:', err)
      } finally {
        if (!cancelled) {
          setSearching(false)
        }
      }
    }, 200)

    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [searchQuery])

  const toggleUser = (user: UserProfile) => {
    setSelectedUsers((prev) => {
      const next = new Map(prev)
      if (next.has(user.id)) {
        next.delete(user.id)
      } else {
        next.set(user.id, user)
      }
      return next
    })
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    const cleanTitle = title.trim()
    if (!cleanTitle) {
      setError('Please provide a group name.')
      return
    }

    if (!isPublic && selectedUsers.size === 0) {
      setError('Please select at least one participant for a private group.')
      return
    }

    setCreating(true)
    try {
      const participantIds = Array.from(selectedUsers.keys())
      const conv = await messagingService.createGroupConversation(
        cleanTitle,
        participantIds,
        description.trim(),
        undefined,
        isPublic
      )
      onNotice?.(isPublic ? 'Public community created!' : 'Group conversation created!')
      onCreated(conv)
      onClose()
    } catch (err: unknown) {
      console.error('Failed to create group:', err)
      setError(err instanceof Error ? err.message : 'Failed to create group conversation.')
    } finally {
      setCreating(false)
    }
  }

  return (
    <Dialog
      isOpen
      title={isPublic ? 'Create Public Community' : 'New Group Conversation'}
      onClose={onClose}
      maxWidth={520}
    >
      <form onSubmit={handleCreate} className="flex flex-col gap-4 py-1">
        {/* Header Icon & Intro */}
        <div className="flex flex-col items-center text-center gap-2">
          <div className="w-12 h-12 rounded-2xl bg-[#C8B89A]/15 border border-[#C8B89A]/30 flex items-center justify-center text-[#DEC9B2]">
            {isPublic ? <Globe size={24} /> : <Users size={24} />}
          </div>
          <p className="text-xs text-[#827E76] leading-relaxed max-w-sm">
            {isPublic
              ? 'Public communities are open to discover and join. Multi-recipient group E2EE is not yet implemented, so sending group messages is disabled in this release.'
              : 'Private group rooms support role and member management. Multi-recipient group E2EE is not yet implemented, so sending group messages is disabled in this release.'}
          </p>
        </div>

        {/* Group Name & Description */}
        <div className="flex flex-col gap-3">
          <TextField
            label="Group Name"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g. Cryptography Working Group"
            required
            autoFocus
          />

          <div className="flex flex-col gap-1">
            <label className="text-xs font-medium text-[#DEC9B2]">Description (Optional)</label>
            <textarea
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="What is this group about?"
              rows={2}
              className="w-full p-2.5 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)] text-xs text-[#F2EFE8] focus:border-[#C8B89A] focus:outline-none resize-none"
            />
          </div>
        </div>

        {/* Public / Private Toggle Card */}
        <button
          type="button"
          role="switch"
          aria-checked={isPublic}
          onClick={() => setIsPublic(!isPublic)}
          className={`w-full p-3 rounded-xl border cursor-pointer transition-all flex items-center justify-between gap-3 ${
            isPublic
              ? 'bg-[#C8B89A]/10 border-[#C8B89A]/40'
              : 'bg-[rgba(30,28,26,0.6)] border-[rgba(200,184,154,0.14)]'
          }`}
        >
          <div className="flex items-center gap-3">
            <div
              className={`w-9 h-9 rounded-xl flex items-center justify-center shrink-0 ${
                isPublic ? 'bg-[#C8B89A]/20 text-[#DEC9B2]' : 'bg-[rgba(20,18,16,0.8)] text-[#827E76]'
              }`}
            >
              {isPublic ? <Globe size={18} /> : <Lock size={18} />}
            </div>
            <div className="flex flex-col text-left">
              <span className="text-xs font-semibold text-[#F2EFE8]">
                {isPublic ? 'Public Community' : 'Private Group'}
              </span>
              <span className="text-[11px] text-[#827E76]">
                {isPublic
                  ? 'Visible in Discover feed. Anyone can explore and join.'
                  : 'Invite-only. Hidden from Discover feed.'}
              </span>
            </div>
          </div>
          <div
            className={`w-5 h-5 rounded-md border flex items-center justify-center transition-colors ${
              isPublic
                ? 'bg-[#C8B89A] border-[#C8B89A] text-[#141210]'
                : 'border-[rgba(200,184,154,0.25)] bg-[rgba(20,18,16,0.6)]'
            }`}
          >
            {isPublic && <Check size={13} strokeWidth={3} />}
          </div>
        </button>

        {/* Selected Participants Chips */}
        {selectedUsers.size > 0 && (
          <div className="flex flex-col gap-1.5">
            <label className="text-xs font-medium text-[#DEC9B2]">
              Selected Participants ({selectedUsers.size})
            </label>
            <div className="flex flex-wrap gap-1.5 max-h-24 overflow-y-auto p-1.5 rounded-xl bg-[rgba(24,22,19,0.5)] border border-[rgba(200,184,154,0.12)]">
              {Array.from(selectedUsers.values()).map((user) => (
                <div
                  key={user.id}
                  className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#C8B89A]/15 border border-[#C8B89A]/30 text-xs text-[#F2EFE8]"
                >
                  <span className="truncate max-w-[120px]">{user.display_name || user.username}</span>
                  <button
                    type="button"
                    onClick={() => toggleUser(user)}
                    className="p-0.5 rounded-full hover:bg-[rgba(255,255,255,0.1)] text-[#827E76] hover:text-[#F2EFE8]"
                  >
                    <X size={12} />
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* User Search & Picker */}
        <div className="flex flex-col gap-2">
          <label className="text-xs font-medium text-[#DEC9B2]">Add Members</label>
          <div className="relative">
            <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#827E76]" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search users by name or @username..."
              className="w-full pl-9 pr-3 py-2 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)] text-xs text-[#F2EFE8] focus:border-[#C8B89A] focus:outline-none placeholder-[#827E76]"
            />
          </div>

          {searching && (
            <div className="text-xs text-[#827E76] text-center py-2 animate-pulse">
              Searching users...
            </div>
          )}

          {searchResults.length > 0 && (
            <div className="flex flex-col gap-1 max-h-44 overflow-y-auto rounded-xl border border-[rgba(200,184,154,0.12)] bg-[rgba(20,18,16,0.8)] p-1">
              {searchResults.map((user) => {
                const isSelected = selectedUsers.has(user.id)
                return (
                  <button
                    key={user.id}
                    type="button"
                    aria-pressed={isSelected}
                    onClick={() => toggleUser(user)}
                    className={`w-full flex items-center justify-between p-2 rounded-lg cursor-pointer transition-colors text-left ${
                      isSelected
                        ? 'bg-[#C8B89A]/15 text-[#F2EFE8]'
                        : 'hover:bg-[rgba(200,184,154,0.06)] text-[#DEC9B2]'
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <Avatar
                        name={user.display_name || user.username}
                        initials={(user.display_name || user.username).slice(0, 2).toUpperCase()}
                        avatarUrl={user.avatar_url || undefined}
                        size="sm"
                      />
                      <div className="flex flex-col min-w-0">
                        <span className="text-xs font-medium truncate text-[#F2EFE8]">
                          {user.display_name || user.username}
                        </span>
                        <span className="text-[10px] text-[#827E76] font-mono truncate">
                          @{user.username}
                        </span>
                      </div>
                    </div>
                    <div
                      className={`w-4 h-4 rounded border flex items-center justify-center transition-colors ${
                        isSelected
                          ? 'bg-[#C8B89A] border-[#C8B89A] text-[#141210]'
                          : 'border-[rgba(200,184,154,0.25)]'
                      }`}
                    >
                      {isSelected && <Check size={11} strokeWidth={3} />}
                    </div>
                  </button>
                )
              })}
            </div>
          )}
        </div>

        {error && (
          <div className="p-3 rounded-xl bg-red-950/40 border border-red-800/40 text-xs text-red-300">
            {error}
          </div>
        )}

        {/* Actions */}
        <div className="flex justify-end gap-2.5 mt-2">
          <Button type="button" variant="secondary" onClick={onClose} disabled={creating}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={creating}>
            {creating ? 'Creating Group...' : isPublic ? 'Launch Community' : 'Create Group'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
