/**
 * Real-Time Event Contracts
 * Designed to connect to the future Go WebSocket server (ws://localhost:8080/ws).
 */

import type { Message, UserPresence, GroupMember } from './models'

export type RealtimeEventType =
  | 'message.created'
  | 'message.updated'
  | 'message.edited'
  | 'message.deleted'
  | 'message.expired'
  | 'message.read'
  | 'reaction.added'
  | 'reaction.removed'
  | 'message.reaction_added'
  | 'message.reaction_removed'
  | 'pinned.updated'
  | 'conversation.pinned_updated'
  | 'settings.updated'
  | 'conversation.settings_updated'
  | 'view_once.consumed'
  | 'message.view_once_consumed'
  | 'conversation.archived'
  | 'conversation.archived_updated'
  | 'conversation.deleted'
  | 'presence.updated'
  | 'typing.started'
  | 'typing.stopped'
  | 'group.member_added'
  | 'group.member_removed'
  | 'group.member_left'
  | 'group.member_joined'
  | 'group.role_updated'
  | 'group.updated'

export interface MessageCreatedPayload {
  conversationId: number | string
  message: Message
}

export interface MessageReadPayload {
  conversationId: number | string
  messageId: number | string
  readAt: string
}

export interface PresenceUpdatedPayload {
  userId: string
  presence: UserPresence
}

export interface TypingEventPayload {
  conversationId: number | string
  userId: string
  userName: string
}

export interface ReactionEventPayload {
  conversation_id?: string | number
  conversationId?: string | number
  message_id?: string | number
  messageId?: string | number
  user_id?: string
  userId?: string
  reaction: string
}

export interface PinnedEventPayload {
  conversation_id?: string | number
  conversationId?: string | number
  message_id?: string | number
  messageId?: string | number
  action: 'pinned' | 'unpinned' | string
  pinned_by?: string
  pinnedBy?: string
}

export interface ConversationDeletedPayload {
  conversation_id?: string | number
  conversationId?: string | number
  deleted_by?: string
  deletedBy?: string
}

export interface ViewOnceConsumedPayload {
  file_id?: string
  fileId?: string
  conversation_id?: string | number
  conversationId?: string | number
  consumed_by?: string
  consumedBy?: string
  message_id?: string | number
  messageId?: string | number
}

export interface GroupMemberAddedPayload {
  conversation_id?: string | number
  conversationId?: string | number
  members?: GroupMember[]
  added_by?: string
  addedBy?: string
}

export interface GroupMemberRemovedPayload {
  conversation_id?: string | number
  conversationId?: string | number
  user_id?: string
  userId?: string
  removed_by?: string
  removedBy?: string
}

export interface GroupMemberLeftPayload {
  conversation_id?: string | number
  conversationId?: string | number
  user_id?: string
  userId?: string
}

export interface GroupMemberJoinedPayload {
  conversation_id?: string | number
  conversationId?: string | number
  user_id?: string
  userId?: string
}

export interface GroupRoleUpdatedPayload {
  conversation_id?: string | number
  conversationId?: string | number
  user_id?: string
  userId?: string
  role: string
}

export interface GroupUpdatedPayload {
  conversation_id?: string | number
  conversationId?: string | number
  title?: string
  description?: string
  avatar_url?: string
  avatarUrl?: string
  is_public?: boolean
  isPublic?: boolean
  updated_by?: string
  updatedBy?: string
}

export interface RealtimeEvent<T = unknown> {
  type: RealtimeEventType
  timestamp: string
  payload: T
}
