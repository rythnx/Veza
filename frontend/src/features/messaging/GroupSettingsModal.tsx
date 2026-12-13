import React, { useState, useEffect, useRef } from 'react'
import {
  Shield,
  UserPlus,
  UserMinus,
  LogOut,
  Edit2,
  Globe,
  Lock,
  Crown,
} from 'lucide-react'
import { Dialog } from '../../components/ui/Dialog'
import { Button } from '../../components/ui/Button'
import { TextField } from '../../components/ui/TextField'
import { Avatar } from '../../components/ui/Avatar'
import { messagingService, usersService, realtimeService } from '../../services/serviceRegistry'
import type { UserProfile } from '../../services/users/usersService'
import type { Conversation, GroupMember } from '../../types/models'
import type {
  GroupMemberAddedPayload,
  GroupMemberRemovedPayload,
  GroupMemberLeftPayload,
  GroupRoleUpdatedPayload,
  GroupUpdatedPayload,
} from '../../types/events'

export interface GroupSettingsModalProps {
  isOpen: boolean
  conversation: Conversation
  onClose: () => void
  onUpdated?: (updated: Conversation) => void
  onLeft?: () => void
  onNotice?: (msg: string) => void
}

export const GroupSettingsModal: React.FC<GroupSettingsModalProps> = (props) => {
  if (!props.isOpen) return null
  return <GroupSettingsModalContent key={String(props.conversation.id)} {...props} />
}

const GroupSettingsModalContent: React.FC<GroupSettingsModalProps> = ({
  conversation,
  onClose,
  onUpdated,
  onLeft,
  onNotice,
}) => {
  const [members, setMembers] = useState<GroupMember[]>([])
  const [loadingMembers, setLoadingMembers] = useState(true)
  const [editing, setEditing] = useState(false)
  const [title, setTitle] = useState(conversation.name || conversation.title || '')
  const [description, setDescription] = useState(conversation.description || '')
  const [isPublic, setIsPublic] = useState(!!conversation.isPublic)
  const [savingMeta, setSavingMeta] = useState(false)

  // Add Member State
  const [addOpen, setAddOpen] = useState(false)
  const [searchQuery, setSearchQuery] = useState('')
  const [searchResults, setSearchResults] = useState<UserProfile[]>([])
  const [searching, setSearching] = useState(false)
  const [addingUser, setAddingUser] = useState(false)
  const [leaving, setLeaving] = useState(false)

  const [error, setError] = useState<string | null>(null)
  const loadSeqRef = useRef(0)

  const isOwner = conversation.myRole === 'owner'
  const isAdmin = isOwner || conversation.myRole === 'admin'

  const loadMembers = async (targetConvId: string | number = conversation.id) => {
    const seq = ++loadSeqRef.current
    setLoadingMembers(true)
    try {
      const list = await messagingService.getGroupMembers(targetConvId)
      if (loadSeqRef.current === seq) {
        setMembers(list)
      }
    } catch (err) {
      console.error('Failed to load group members:', err)
      if (loadSeqRef.current === seq) {
        setError(err instanceof Error ? err.message : 'Failed to load group members.')
      }
    } finally {
      if (loadSeqRef.current === seq) {
        setLoadingMembers(false)
      }
    }
  }

  useEffect(() => {
    let cancelled = false
    const seq = ++loadSeqRef.current
    messagingService
      .getGroupMembers(conversation.id)
      .then((list) => {
        if (!cancelled && loadSeqRef.current === seq) {
          setMembers(list)
        }
      })
      .catch((err) => {
        console.error('Failed to load group members:', err)
        if (!cancelled && loadSeqRef.current === seq) {
          setError(err instanceof Error ? err.message : 'Failed to load group members.')
        }
      })
      .finally(() => {
        if (!cancelled && loadSeqRef.current === seq) {
          setLoadingMembers(false)
        }
      })

    return () => {
      cancelled = true
    }
  }, [conversation.id])

  useEffect(() => {
    const unsubAdded = realtimeService.on<GroupMemberAddedPayload>('group.member_added', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      if (String(convId) !== String(conversation.id)) return
      if (payload?.members && payload.members.length > 0) {
        setMembers((prev) => {
          const existingIds = new Set(prev.map((m) => String(m.id)))
          const newMembers = payload.members!.filter((m) => !existingIds.has(String(m.id)))
          return [...prev, ...newMembers]
        })
      }
    })

    const unsubRemoved = realtimeService.on<GroupMemberRemovedPayload>('group.member_removed', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const targetUserId = payload?.user_id || payload?.userId
      if (String(convId) !== String(conversation.id) || !targetUserId) return
      setMembers((prev) => prev.filter((m) => String(m.id) !== String(targetUserId)))
    })

    const unsubLeft = realtimeService.on<GroupMemberLeftPayload>('group.member_left', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const targetUserId = payload?.user_id || payload?.userId
      if (String(convId) !== String(conversation.id) || !targetUserId) return
      setMembers((prev) => prev.filter((m) => String(m.id) !== String(targetUserId)))
    })

    const unsubRole = realtimeService.on<GroupRoleUpdatedPayload>('group.role_updated', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      const targetUserId = payload?.user_id || payload?.userId
      const role = payload?.role
      if (String(convId) !== String(conversation.id) || !targetUserId || !role) return
      setMembers((prev) =>
        prev.map((m) => (String(m.id) === String(targetUserId) ? { ...m, role } : m))
      )
    })

    const unsubUpdated = realtimeService.on<GroupUpdatedPayload>('group.updated', (payload) => {
      const convId = payload?.conversation_id || payload?.conversationId
      if (String(convId) !== String(conversation.id)) return
      if (!editing) {
        if (payload.title !== undefined) setTitle(payload.title)
        if (payload.description !== undefined) setDescription(payload.description)
        if (payload.is_public !== undefined) setIsPublic(payload.is_public)
        else if (payload.isPublic !== undefined) setIsPublic(payload.isPublic)
      }
    })

    return () => {
      unsubAdded()
      unsubRemoved()
      unsubLeft()
      unsubRole()
      unsubUpdated()
    }
  }, [conversation.id, editing])

  const trimmedQuery = searchQuery.trim()
  useEffect(() => {
    if (trimmedQuery.length < 2) {
      return
    }

    let cancelled = false
    const timer = setTimeout(async () => {
      setSearching(true)
      try {
        const results = await usersService.searchUsers(trimmedQuery)
        if (!cancelled) {
          setSearchResults(results || [])
        }
      } catch (err) {
        console.error('Search error:', err)
      } finally {
        if (!cancelled) {
          setSearching(false)
        }
      }
    }, 250)

    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [trimmedQuery])

  const existingMemberIds = new Set(members.map((m) => m.id))
  const visibleSearchResults =
    trimmedQuery.length >= 2
      ? searchResults.filter((u) => !existingMemberIds.has(u.id))
      : []

  const handleSaveMetadata = async () => {
    const cleanTitle = title.trim()
    if (!cleanTitle) {
      setError('Group name cannot be empty.')
      return
    }
    setSavingMeta(true)
    setError(null)
    try {
      const updated = await messagingService.updateGroupMetadata(conversation.id, {
        title: cleanTitle,
        description: description.trim(),
        is_public: isPublic,
      })
      onUpdated?.(updated)
      setEditing(false)
      onNotice?.('Group settings updated!')
    } catch (err: unknown) {
      console.error('Save metadata error:', err)
      setError(err instanceof Error ? err.message : 'Failed to update group metadata.')
    } finally {
      setSavingMeta(false)
    }
  }

  const handleAddMember = async (userId: string) => {
    setAddingUser(true)
    setError(null)
    try {
      await messagingService.addGroupMembers(conversation.id, [userId])
      setSearchQuery('')
      setSearchResults([])
      setAddOpen(false)
      onNotice?.('Member added to group!')
      loadMembers()
    } catch (err: unknown) {
      console.error('Add member error:', err)
      setError(err instanceof Error ? err.message : 'Failed to add member.')
    } finally {
      setAddingUser(false)
    }
  }

  const handleRemoveMember = async (targetUserId: string) => {
    if (!window.confirm('Are you sure you want to remove this member?')) return
    setError(null)
    try {
      await messagingService.removeGroupMember(conversation.id, targetUserId)
      setMembers((prev) => prev.filter((m) => m.id !== targetUserId))
      onNotice?.('Member removed.')
    } catch (err: unknown) {
      console.error('Remove member error:', err)
      setError(err instanceof Error ? err.message : 'Failed to remove member.')
    }
  }

  const handleRoleChange = async (targetUserId: string, newRole: string) => {
    setError(null)
    try {
      await messagingService.updateGroupMemberRole(conversation.id, targetUserId, newRole)
      setMembers((prev) =>
        prev.map((m) => (m.id === targetUserId ? { ...m, role: newRole } : m))
      )
      onNotice?.(`Role updated to ${newRole}.`)
    } catch (err: unknown) {
      console.error('Role update error:', err)
      setError(err instanceof Error ? err.message : 'Failed to change role.')
    }
  }

  const handleLeaveGroup = async () => {
    if (leaving) return
    if (!window.confirm('Are you sure you want to leave this group?')) return
    setLeaving(true)
    setError(null)
    try {
      await messagingService.leaveGroup(conversation.id)
      onNotice?.('You left the group.')
      onClose()
      onLeft?.()
    } catch (err: unknown) {
      console.error('Leave group error:', err)
      setError(err instanceof Error ? err.message : 'Failed to leave group.')
    } finally {
      setLeaving(false)
    }
  }

  return (
    <Dialog
      isOpen
      title="Group Overview"
      onClose={onClose}
      maxWidth={540}
    >
      <div className="flex flex-col gap-5 py-1">
        {/* Top Header Card */}
        <div className="p-4 rounded-2xl bg-[rgba(26,22,18,0.7)] border border-[rgba(200,184,154,0.18)] flex flex-col gap-3">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3.5 min-w-0">
              <Avatar
                name={conversation.name || 'Group'}
                initials={(conversation.name || 'Group').slice(0, 2).toUpperCase()}
                avatarUrl={conversation.avatarUrl}
                size="lg"
              />
              <div className="flex flex-col min-w-0">
                <div className="flex items-center gap-2">
                  <h3 className="text-base font-semibold text-[#F2EFE8] truncate">
                    {conversation.name}
                  </h3>
                  {conversation.isPublic ? (
                    <span className="inline-flex items-center gap-1 text-[10px] font-medium px-2 py-0.5 rounded-full bg-[#8DA88C]/15 border border-[#8DA88C]/30 text-[#8DA88C]">
                      <Globe size={11} /> Public
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-[10px] font-medium px-2 py-0.5 rounded-full bg-[rgba(200,184,154,0.12)] border border-[rgba(200,184,154,0.2)] text-[#DEC9B2]">
                      <Lock size={11} /> Private
                    </span>
                  )}
                </div>
                <span className="text-xs text-[#827E76]">
                  {loadingMembers ? 'Loading members...' : `${members.length} members`}
                </span>
              </div>
            </div>

            {isAdmin && !editing && (
              <button
                type="button"
                onClick={() => setEditing(true)}
                className="p-2 rounded-xl text-[#827E76] hover:text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.1)] transition-colors"
                title="Edit Group"
              >
                <Edit2 size={16} />
              </button>
            )}
          </div>

          {!editing ? (
            conversation.description && (
              <p className="text-xs text-[#C8B89A] leading-relaxed pt-1 border-t border-[rgba(200,184,154,0.08)]">
                {conversation.description}
              </p>
            )
          ) : (
            <div className="flex flex-col gap-3 pt-2 border-t border-[rgba(200,184,154,0.1)]">
              <TextField
                label="Group Title"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
              />
              <div className="flex flex-col gap-1">
                <label className="text-xs font-medium text-[#DEC9B2]">Description</label>
                <textarea
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  rows={2}
                  className="w-full p-2.5 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)] text-xs text-[#F2EFE8] focus:border-[#C8B89A] focus:outline-none resize-none"
                />
              </div>

              {isOwner && (
                <label className="flex items-center gap-2 text-xs text-[#DEC9B2] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={isPublic}
                    onChange={(e) => setIsPublic(e.target.checked)}
                    className="rounded border-[rgba(200,184,154,0.2)] bg-[rgba(24,22,19,0.7)] text-[#C8B89A] focus:ring-0"
                  />
                  <span>Make this a Public Community (Discoverable)</span>
                </label>
              )}

              <div className="flex justify-end gap-2">
                <Button type="button" variant="secondary" onClick={() => setEditing(false)} disabled={savingMeta}>
                  Cancel
                </Button>
                <Button type="button" variant="primary" onClick={handleSaveMetadata} disabled={savingMeta}>
                  {savingMeta ? 'Saving...' : 'Save Changes'}
                </Button>
              </div>
            </div>
          )}
        </div>

        {/* Member Management Section */}
        <div className="flex flex-col gap-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-[#C8B89A]">
              Members ({members.length})
            </h4>
            {isAdmin && !addOpen && (
              <button
                type="button"
                onClick={() => setAddOpen(true)}
                className="flex items-center gap-1.5 text-xs text-[#DEC9B2] hover:text-[#F2EFE8] hover:underline"
              >
                <UserPlus size={14} />
                <span>Add Member</span>
              </button>
            )}
          </div>

          {/* Add Member Search Box */}
          {addOpen && (
            <div className="p-3 rounded-xl bg-[rgba(30,26,22,0.8)] border border-[rgba(200,184,154,0.18)] flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[#F2EFE8]">Add to Group</span>
                <button
                  type="button"
                  onClick={() => {
                    setAddOpen(false)
                    setSearchQuery('')
                    setSearchResults([])
                  }}
                  className="text-xs text-[#827E76] hover:text-[#DEC9B2]"
                >
                  Cancel
                </button>
              </div>
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search user to add..."
                className="w-full px-3 py-1.5 rounded-lg bg-[rgba(20,18,16,0.8)] border border-[rgba(200,184,154,0.16)] text-xs text-[#F2EFE8] focus:border-[#C8B89A] focus:outline-none"
                autoFocus
              />
              {searching && <span className="text-[11px] text-[#827E76]">Searching...</span>}
              {visibleSearchResults.length > 0 && (
                <div className="flex flex-col gap-1 max-h-36 overflow-y-auto pt-1">
                  {visibleSearchResults.map((u) => (
                    <div
                      key={u.id}
                      className="flex items-center justify-between p-1.5 rounded hover:bg-[rgba(200,184,154,0.08)] text-xs"
                    >
                      <span className="text-[#F2EFE8] truncate">{u.display_name || u.username}</span>
                      <Button
                        type="button"
                        variant="secondary"
                        onClick={() => handleAddMember(u.id)}
                        disabled={addingUser}
                        className="py-1 px-2.5 text-[11px]"
                      >
                        Add
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Members List */}
          <div className="flex flex-col gap-1.5 max-h-60 overflow-y-auto">
            {loadingMembers ? (
              <div className="text-xs text-[#827E76] text-center py-4">Loading members...</div>
            ) : (
              members.map((m) => (
                <div
                  key={m.id}
                  className="flex items-center justify-between p-2.5 rounded-xl bg-[rgba(24,20,16,0.5)] border border-[rgba(200,184,154,0.1)] text-xs"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Avatar
                      name={m.displayName || m.username}
                      initials={(m.displayName || m.username).slice(0, 2).toUpperCase()}
                      avatarUrl={m.avatarUrl}
                      size="sm"
                    />
                    <div className="flex flex-col min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="font-medium text-[#F2EFE8] truncate">
                          {m.displayName || m.username}
                        </span>
                        {m.role === 'owner' && (
                          <span className="inline-flex items-center gap-1 text-[10px] text-[#DEC9B2] px-1.5 py-0.2 rounded bg-[#C8B89A]/15 font-mono">
                            <Crown size={10} className="text-[#C8B89A]" /> Owner
                          </span>
                        )}
                        {m.role === 'admin' && (
                          <span className="inline-flex items-center gap-1 text-[10px] text-[#8DA88C] px-1.5 py-0.2 rounded bg-[#8DA88C]/15 font-mono">
                            <Shield size={10} /> Admin
                          </span>
                        )}
                      </div>
                      <span className="text-[11px] text-[#827E76] font-mono">@{m.username}</span>
                    </div>
                  </div>

                  {/* Actions for Owner/Admin */}
                  <div className="flex items-center gap-1 shrink-0">
                    {isOwner && m.role !== 'owner' && (
                      <button
                        type="button"
                        onClick={() => handleRoleChange(m.id, m.role === 'admin' ? 'member' : 'admin')}
                        className="px-2 py-1 rounded text-[11px] text-[#DEC9B2] hover:bg-[rgba(200,184,154,0.1)] transition-colors"
                        title={m.role === 'admin' ? 'Demote to Member' : 'Promote to Admin'}
                      >
                        {m.role === 'admin' ? 'Demote' : 'Make Admin'}
                      </button>
                    )}
                    {isAdmin && m.role !== 'owner' && (
                      <button
                        type="button"
                        onClick={() => handleRemoveMember(m.id)}
                        className="p-1.5 rounded text-red-400 hover:bg-red-950/30 transition-colors"
                        title="Remove member"
                      >
                        <UserMinus size={14} />
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {error && (
          <div className="p-3 rounded-xl bg-red-950/40 border border-red-800/40 text-xs text-red-300">
            {error}
          </div>
        )}

        {/* Footer Actions */}
        <div className="flex items-center justify-between pt-2 border-t border-[rgba(200,184,154,0.1)]">
          <button
            type="button"
            disabled={leaving}
            onClick={handleLeaveGroup}
            className="flex items-center gap-1.5 text-xs text-red-400 hover:text-red-300 transition-colors disabled:opacity-50"
          >
            <LogOut size={14} />
            <span>{leaving ? 'Leaving...' : 'Leave Group'}</span>
          </button>
          <Button type="button" variant="secondary" onClick={onClose}>
            Done
          </Button>
        </div>
      </div>
    </Dialog>
  )
}
