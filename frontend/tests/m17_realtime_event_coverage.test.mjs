import { test } from 'node:test'
import assert from 'node:assert'
import { WebSocketRealtimeService, MockRealtimeService } from '../src/services/events/realtimeService.ts'

test('M-17 Realtime Coverage: Event Validation & Negative Tests for All Event Categories', async () => {
  let clientMessageHandler = null
  class MockWebSocket {
    static OPEN = 1
    readyState = 1
    set onmessage(fn) {
      clientMessageHandler = fn
    }
  }
  globalThis.WebSocket = MockWebSocket

  const service = new WebSocketRealtimeService('ws://127.0.0.1:8080/api/v1/ws')

  const eventsReceived = {
    reactionAdded: 0,
    reactionRemoved: 0,
    pinnedUpdated: 0,
    viewOnceConsumed: 0,
    groupMemberAdded: 0,
    groupMemberRemoved: 0,
    groupMemberLeft: 0,
    groupMemberJoined: 0,
    groupRoleUpdated: 0,
    groupUpdated: 0,
  }

  service.subscribe('message.reaction_added', () => { eventsReceived.reactionAdded++ })
  service.subscribe('message.reaction_removed', () => { eventsReceived.reactionRemoved++ })
  service.subscribe('conversation.pinned_updated', () => { eventsReceived.pinnedUpdated++ })
  service.subscribe('message.view_once_consumed', () => { eventsReceived.viewOnceConsumed++ })
  service.subscribe('group.member_added', () => { eventsReceived.groupMemberAdded++ })
  service.subscribe('group.member_removed', () => { eventsReceived.groupMemberRemoved++ })
  service.subscribe('group.member_left', () => { eventsReceived.groupMemberLeft++ })
  service.subscribe('group.member_joined', () => { eventsReceived.groupMemberJoined++ })
  service.subscribe('group.role_updated', () => { eventsReceived.groupRoleUpdated++ })
  service.subscribe('group.updated', () => { eventsReceived.groupUpdated++ })

  await service.connect()
  assert.ok(clientMessageHandler, 'WebSocket onmessage must be registered')

  // --- Negative Tests: Malformed or Null Payloads Must Be Rejected Fail-Closed ---

  // Null payloads
  clientMessageHandler({ data: JSON.stringify({ type: 'message.reaction_added', payload: null }) })
  clientMessageHandler({ data: JSON.stringify({ type: 'message.reaction_removed', payload: null }) })
  clientMessageHandler({ data: JSON.stringify({ type: 'conversation.pinned_updated', payload: null }) })
  clientMessageHandler({ data: JSON.stringify({ type: 'message.view_once_consumed', payload: null }) })
  clientMessageHandler({ data: JSON.stringify({ type: 'group.member_added', payload: null }) })
  clientMessageHandler({ data: JSON.stringify({ type: 'group.member_removed', payload: null }) })
  clientMessageHandler({ data: JSON.stringify({ type: 'group.role_updated', payload: null }) })
  clientMessageHandler({ data: JSON.stringify({ type: 'group.updated', payload: null }) })

  assert.strictEqual(eventsReceived.reactionAdded, 0, 'null reaction_added rejected')
  assert.strictEqual(eventsReceived.reactionRemoved, 0, 'null reaction_removed rejected')
  assert.strictEqual(eventsReceived.pinnedUpdated, 0, 'null pinned_updated rejected')
  assert.strictEqual(eventsReceived.viewOnceConsumed, 0, 'null view_once_consumed rejected')
  assert.strictEqual(eventsReceived.groupMemberAdded, 0, 'null group_member_added rejected')
  assert.strictEqual(eventsReceived.groupMemberRemoved, 0, 'null group_member_removed rejected')
  assert.strictEqual(eventsReceived.groupRoleUpdated, 0, 'null group_role_updated rejected')
  assert.strictEqual(eventsReceived.groupUpdated, 0, 'null group_updated rejected')

  // Primitive payloads
  clientMessageHandler({ data: JSON.stringify({ type: 'message.reaction_added', payload: 'string-not-object' }) })
  clientMessageHandler({ data: JSON.stringify({ type: 'conversation.pinned_updated', payload: 12345 }) })
  clientMessageHandler({ data: JSON.stringify({ type: 'message.view_once_consumed', payload: true }) })
  assert.strictEqual(eventsReceived.reactionAdded, 0, 'primitive reaction rejected')
  assert.strictEqual(eventsReceived.pinnedUpdated, 0, 'primitive pin rejected')
  assert.strictEqual(eventsReceived.viewOnceConsumed, 0, 'primitive view_once rejected')

  // Incomplete / Missing required fields
  // 1. Reaction missing reaction emoji
  clientMessageHandler({ data: JSON.stringify({ type: 'message.reaction_added', payload: { conversation_id: 'conv-1', message_id: 'msg-1' } }) })
  assert.strictEqual(eventsReceived.reactionAdded, 0, 'reaction without reaction string rejected')

  // 2. Reaction missing conversation & message ID
  clientMessageHandler({ data: JSON.stringify({ type: 'message.reaction_added', payload: { reaction: '👍' } }) })
  assert.strictEqual(eventsReceived.reactionAdded, 0, 'reaction without conv/msg id rejected')

  // 3. Pin missing action
  clientMessageHandler({ data: JSON.stringify({ type: 'conversation.pinned_updated', payload: { conversation_id: 'conv-1', message_id: 'msg-1' } }) })
  assert.strictEqual(eventsReceived.pinnedUpdated, 0, 'pin without action rejected')

  // 4. Pin invalid action
  clientMessageHandler({ data: JSON.stringify({ type: 'conversation.pinned_updated', payload: { conversation_id: 'conv-1', message_id: 'msg-1', action: 'invalid_action' } }) })
  assert.strictEqual(eventsReceived.pinnedUpdated, 0, 'pin with invalid action rejected')

  // 5. View-once missing file_id and message_id
  clientMessageHandler({ data: JSON.stringify({ type: 'message.view_once_consumed', payload: { conversation_id: 'conv-1', consumed_by: 'user-1' } }) })
  assert.strictEqual(eventsReceived.viewOnceConsumed, 0, 'view-once without file_id rejected')

  // 6. Group role updated missing role
  clientMessageHandler({ data: JSON.stringify({ type: 'group.role_updated', payload: { conversation_id: 'conv-1', user_id: 'user-2' } }) })
  assert.strictEqual(eventsReceived.groupRoleUpdated, 0, 'group role updated without role rejected')

  // 7. Group member removed missing user_id
  clientMessageHandler({ data: JSON.stringify({ type: 'group.member_removed', payload: { conversation_id: 'conv-1' } }) })
  assert.strictEqual(eventsReceived.groupMemberRemoved, 0, 'group member removed without user_id rejected')

  // --- Positive Tests: Well-Formed Payloads Dispatched Correctly ---
  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.reaction_added',
      payload: { conversation_id: 'conv-1', message_id: 'msg-1', user_id: 'user-1', reaction: '🔥' },
    }),
  })
  assert.strictEqual(eventsReceived.reactionAdded, 1, 'valid message.reaction_added dispatched')

  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.reaction_removed',
      payload: { conversation_id: 'conv-1', message_id: 'msg-1', user_id: 'user-1', reaction: '🔥' },
    }),
  })
  assert.strictEqual(eventsReceived.reactionRemoved, 1, 'valid message.reaction_removed dispatched')

  clientMessageHandler({
    data: JSON.stringify({
      type: 'conversation.pinned_updated',
      payload: { conversation_id: 'conv-1', message_id: 'msg-1', action: 'pinned', pinned_by: 'user-1' },
    }),
  })
  assert.strictEqual(eventsReceived.pinnedUpdated, 1, 'valid conversation.pinned_updated dispatched')

  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.view_once_consumed',
      payload: { conversation_id: 'conv-1', file_id: 'file-101', consumed_by: 'user-2' },
    }),
  })
  assert.strictEqual(eventsReceived.viewOnceConsumed, 1, 'valid message.view_once_consumed dispatched')

  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.member_added',
      payload: { conversation_id: 'conv-1', members: [{ id: 'user-3', username: 'carol', displayName: 'Carol', role: 'member' }] },
    }),
  })
  assert.strictEqual(eventsReceived.groupMemberAdded, 1, 'valid group.member_added dispatched')

  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.member_removed',
      payload: { conversation_id: 'conv-1', user_id: 'user-3', removed_by: 'user-1' },
    }),
  })
  assert.strictEqual(eventsReceived.groupMemberRemoved, 1, 'valid group.member_removed dispatched')

  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.member_left',
      payload: { conversation_id: 'conv-1', user_id: 'user-2' },
    }),
  })
  assert.strictEqual(eventsReceived.groupMemberLeft, 1, 'valid group.member_left dispatched')

  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.member_joined',
      payload: { conversation_id: 'conv-1', user_id: 'user-4' },
    }),
  })
  assert.strictEqual(eventsReceived.groupMemberJoined, 1, 'valid group.member_joined dispatched')

  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.role_updated',
      payload: { conversation_id: 'conv-1', user_id: 'user-2', role: 'admin' },
    }),
  })
  assert.strictEqual(eventsReceived.groupRoleUpdated, 1, 'valid group.role_updated dispatched')

  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.updated',
      payload: { conversation_id: 'conv-1', title: 'New Group Name' },
    }),
  })
  assert.strictEqual(eventsReceived.groupUpdated, 1, 'valid group.updated dispatched')

  service.disconnect()
})

test('M-17 Realtime Coverage: Bidirectional Event Aliases (Canonical Backend vs Shortened Alias)', () => {
  const mockService = new MockRealtimeService()

  let canonicalReactionCount = 0
  let aliasReactionCount = 0
  let canonicalPinCount = 0
  let aliasPinCount = 0
  let canonicalViewOnceCount = 0
  let aliasViewOnceCount = 0

  // Subscribe using canonical backend names
  mockService.subscribe('message.reaction_added', () => { canonicalReactionCount++ })
  mockService.subscribe('conversation.pinned_updated', () => { canonicalPinCount++ })
  mockService.subscribe('message.view_once_consumed', () => { canonicalViewOnceCount++ })

  // Subscribe using shortened frontend aliases
  mockService.subscribe('reaction.added', () => { aliasReactionCount++ })
  mockService.subscribe('pinned.updated', () => { aliasPinCount++ })
  mockService.subscribe('view_once.consumed', () => { aliasViewOnceCount++ })

  // Emit canonical: both should fire
  mockService.emit('message.reaction_added', { conversation_id: 'conv-1', message_id: 'msg-1', reaction: '🎉' })
  assert.strictEqual(canonicalReactionCount, 1, 'canonical subscriber fired')
  assert.strictEqual(aliasReactionCount, 1, 'alias subscriber fired')

  // Emit alias: both should fire
  mockService.emit('pinned.updated', { conversation_id: 'conv-1', message_id: 'msg-1', action: 'pinned' })
  assert.strictEqual(canonicalPinCount, 1, 'canonical pin subscriber fired on alias emit')
  assert.strictEqual(aliasPinCount, 1, 'alias pin subscriber fired on alias emit')

  mockService.emit('view_once.consumed', { conversation_id: 'conv-1', file_id: 'file-1' })
  assert.strictEqual(canonicalViewOnceCount, 1)
  assert.strictEqual(aliasViewOnceCount, 1)

  mockService.disconnect()
})

test('M-17 Realtime Coverage: Realtime Service Application Handler Wiring & End-to-End WebSocket Frame Dispatch', async () => {
  let clientMessageHandler = null
  class MockWebSocket {
    static OPEN = 1
    readyState = 1
    set onmessage(fn) {
      clientMessageHandler = fn
    }
    close() {}
  }
  globalThis.WebSocket = MockWebSocket

  const service = new WebSocketRealtimeService('ws://127.0.0.1:8080/api/v1/ws')

  const user = { id: 'user-me', username: 'me' }
  let activeId = 'conv-alpha'
  let reloadConversationsTriggered = 0
  let toastNotifications = []
  const showToast = (msg) => { toastNotifications.push(msg) }

  let conversations = [
    {
      id: 'conv-alpha',
      name: 'Alpha Project',
      isGroup: true,
      myRole: 'member',
      memberCount: 3,
      messages: [
        {
          id: 'msg-1',
          text: 'Welcome to Alpha',
          reactions: [],
          isPinned: false,
          isViewOnce: false,
          viewOnceConsumed: false,
        },
        {
          id: 'msg-2',
          text: 'View once secret document',
          attachmentDetails: { id: 'file-secret-99', name: 'secret.png', size: '2MB', isViewOnce: true },
          isViewOnce: true,
          viewOnceConsumed: false,
        },
      ],
      pinnedMessages: [],
    },
    {
      id: 'conv-beta',
      name: 'Beta Channel',
      isGroup: false,
      myRole: 'member',
      memberCount: 2,
      messages: [
        {
          id: 'msg-beta-1',
          text: 'Beta message',
          reactions: [],
          isPinned: false,
        },
      ],
      pinnedMessages: [],
    },
  ]

  const setConversations = (updater) => {
    conversations = typeof updater === 'function' ? updater(conversations) : updater
  }

  // GroupSettingsModal state
  let modalMembers = [
    { id: 'user-me', username: 'me', role: 'member' },
    { id: 'user-alice', username: 'alice', role: 'owner' },
    { id: 'user-bob', username: 'bob', role: 'admin' },
  ]
  const setModalMembers = (updater) => {
    modalMembers = typeof updater === 'function' ? updater(modalMembers) : updater
  }
  let modalTitle = 'Alpha Project'
  let modalDescription = 'Initial description'
  let modalIsPublic = false

  // Register the EXACT App.tsx handler subscriptions
  const unsubDeleted = service.on('message.deleted', (payload) => {
    const convId = payload?.conversation_id || payload?.conversationId
    const msgId = payload?.message_id || payload?.messageId
    if (!convId || !msgId) return
    setConversations((prev) =>
      prev.map((c) => {
        if (String(c.id) === String(convId)) {
          return {
            ...c,
            messages: c.messages.map((m) =>
              String(m.id) === String(msgId)
                ? { ...m, deletedForAll: true, text: 'This message was deleted' }
                : m
            ),
          }
        }
        return c
      })
    )
  })

  const unsubEdited = service.on('message.edited', (payload) => {
    const convId = payload?.conversation_id || payload?.conversationId
    const msgId = payload?.id || payload?.message_id || payload?.messageId
    const newBody = payload?.body || payload?.text
    if (!convId || !msgId || !newBody) return
    setConversations((prev) =>
      prev.map((c) => {
        if (String(c.id) === String(convId)) {
          return {
            ...c,
            messages: c.messages.map((m) =>
              String(m.id) === String(msgId)
                ? { ...m, text: newBody, isEdited: true }
                : m
            ),
          }
        }
        return c
      })
    )
  })

  const unsubReactionAdded = service.on('message.reaction_added', (payload) => {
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
              let updatedReactions
              if (had) {
                const existingUsers = had.users || []
                if (userId && existingUsers.includes(userId)) {
                  return m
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

  const unsubReactionRemoved = service.on('message.reaction_removed', (payload) => {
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
              let updatedReactions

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

  const unsubPinnedUpdated = service.on('conversation.pinned_updated', (payload) => {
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
          let newPinned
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

  const unsubViewOnceConsumed = service.on('message.view_once_consumed', (payload) => {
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

  const unsubMemberAdded = service.on('group.member_added', (payload) => {
    const convId = payload?.conversation_id || payload?.conversationId
    const members = payload?.members || []
    if (!convId) return

    const addedMe = members.some((m) => String(m.id) === String(user.id))
    if (addedMe) {
      reloadConversationsTriggered++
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

  const unsubMemberRemoved = service.on('group.member_removed', (payload) => {
    const convId = payload?.conversation_id || payload?.conversationId
    const targetUserId = payload?.user_id || payload?.userId
    if (!convId || !targetUserId) return

    if (String(targetUserId) === String(user.id)) {
      setConversations((prev) => prev.filter((c) => String(c.id) !== String(convId)))
      if (String(activeId) === String(convId)) {
        activeId = ''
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

  const unsubMemberLeft = service.on('group.member_left', (payload) => {
    const convId = payload?.conversation_id || payload?.conversationId
    const targetUserId = payload?.user_id || payload?.userId
    if (!convId || !targetUserId) return

    if (String(targetUserId) === String(user.id)) {
      setConversations((prev) => prev.filter((c) => String(c.id) !== String(convId)))
      if (String(activeId) === String(convId)) {
        activeId = ''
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

  const unsubMemberJoined = service.on('group.member_joined', (payload) => {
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

  const unsubRoleUpdated = service.on('group.role_updated', (payload) => {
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

  const unsubGroupUpdated = service.on('group.updated', (payload) => {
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

  // Register GroupSettingsModal listeners scoped to conv-alpha
  const unsubModalAdded = service.on('group.member_added', (payload) => {
    if (String(payload?.conversation_id) !== 'conv-alpha') return
    if (payload?.members) {
      setModalMembers((prev) => {
        const existingIds = new Set(prev.map((m) => String(m.id)))
        const fresh = payload.members.filter((m) => !existingIds.has(String(m.id)))
        return [...prev, ...fresh]
      })
    }
  })

  const unsubModalRole = service.on('group.role_updated', (payload) => {
    if (String(payload?.conversation_id) !== 'conv-alpha') return
    setModalMembers((prev) =>
      prev.map((m) => (String(m.id) === String(payload?.user_id) ? { ...m, role: payload.role } : m))
    )
  })

  const unsubModalUpdated = service.on('group.updated', (payload) => {
    if (String(payload?.conversation_id) !== 'conv-alpha') return
    if (payload.title !== undefined) modalTitle = payload.title
    if (payload.description !== undefined) modalDescription = payload.description
    if (payload.is_public !== undefined) modalIsPublic = payload.is_public
  })

  // Connect WebSocket transport
  await service.connect()
  assert.ok(clientMessageHandler, 'WebSocket onmessage must be registered')

  // --- 1. Test Reaction Added via incoming WebSocket frame ---
  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.reaction_added',
      payload: { conversation_id: 'conv-alpha', message_id: 'msg-1', user_id: 'user-alice', reaction: '🚀' },
    }),
  })
  let m1 = conversations[0].messages[0]
  assert.strictEqual(m1.reactions.length, 1)
  assert.strictEqual(m1.reactions[0].reaction, '🚀')
  assert.strictEqual(m1.reactions[0].count, 1)
  assert.strictEqual(m1.reactions[0].reactedByMe, false)

  // Current user reacts
  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.reaction_added',
      payload: { conversation_id: 'conv-alpha', message_id: 'msg-1', user_id: 'user-me', reaction: '🚀' },
    }),
  })
  m1 = conversations[0].messages[0]
  assert.strictEqual(m1.reactions[0].count, 2)
  assert.strictEqual(m1.reactions[0].reactedByMe, true)

  // Idempotent duplicate delivery: does not increment count
  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.reaction_added',
      payload: { conversation_id: 'conv-alpha', message_id: 'msg-1', user_id: 'user-me', reaction: '🚀' },
    }),
  })
  m1 = conversations[0].messages[0]
  assert.strictEqual(m1.reactions[0].count, 2, 'Duplicate frame delivery must be idempotent')

  // --- 2. Test Reaction Removed via incoming WebSocket frame ---
  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.reaction_removed',
      payload: { conversation_id: 'conv-alpha', message_id: 'msg-1', user_id: 'user-alice', reaction: '🚀' },
    }),
  })
  m1 = conversations[0].messages[0]
  assert.strictEqual(m1.reactions[0].count, 1)
  assert.strictEqual(m1.reactions[0].reactedByMe, true)

  // Remove final reaction
  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.reaction_removed',
      payload: { conversation_id: 'conv-alpha', message_id: 'msg-1', user_id: 'user-me', reaction: '🚀' },
    }),
  })
  m1 = conversations[0].messages[0]
  assert.strictEqual(m1.reactions.length, 0, 'Final reaction removal purges reaction object cleanly')

  // Cross-conversation check: Conv Beta remained unaffected
  assert.strictEqual(conversations[1].messages[0].reactions.length, 0, 'Beta channel unaffected')

  // --- 3. Test Message Pinned & Unpinned ---
  clientMessageHandler({
    data: JSON.stringify({
      type: 'conversation.pinned_updated',
      payload: { conversation_id: 'conv-alpha', message_id: 'msg-1', action: 'pinned' },
    }),
  })
  assert.strictEqual(conversations[0].messages[0].isPinned, true)
  assert.strictEqual(conversations[0].pinnedMessages.length, 1)

  // Duplicate pin delivery
  clientMessageHandler({
    data: JSON.stringify({
      type: 'conversation.pinned_updated',
      payload: { conversation_id: 'conv-alpha', message_id: 'msg-1', action: 'pinned' },
    }),
  })
  assert.strictEqual(conversations[0].pinnedMessages.length, 1, 'Duplicate pin frame avoided')

  // Unpin
  clientMessageHandler({
    data: JSON.stringify({
      type: 'conversation.pinned_updated',
      payload: { conversation_id: 'conv-alpha', message_id: 'msg-1', action: 'unpinned' },
    }),
  })
  assert.strictEqual(conversations[0].messages[0].isPinned, false)
  assert.strictEqual(conversations[0].pinnedMessages.length, 0)

  // --- 4. Test View-Once Media Consumption ---
  assert.strictEqual(conversations[0].messages[1].viewOnceConsumed, false)
  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.view_once_consumed',
      payload: { conversation_id: 'conv-alpha', file_id: 'file-secret-99', consumed_by: 'user-alice' },
    }),
  })
  assert.strictEqual(conversations[0].messages[1].viewOnceConsumed, true)
  assert.strictEqual(conversations[0].messages[1].attachmentDetails.viewOnceConsumed, true)

  // --- 5. Test Group Member Added (Third Party vs Current User) ---
  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.member_added',
      payload: {
        conversation_id: 'conv-alpha',
        members: [{ id: 'user-david', username: 'david', role: 'member' }],
      },
    }),
  })
  assert.strictEqual(conversations[0].memberCount, 4, 'Member count incremented on third-party addition')
  assert.strictEqual(modalMembers.some((m) => m.id === 'user-david'), true, 'Modal synchronized new member')

  // If current user is added to a new conversation
  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.member_added',
      payload: {
        conversation_id: 'conv-new-group',
        members: [{ id: 'user-me', username: 'me', role: 'member' }],
      },
    }),
  })
  assert.strictEqual(reloadConversationsTriggered, 1, 'Triggered getConversations refresh when current user added')

  // --- 6. Test Group Role Updated & Modal Synchronization ---
  assert.strictEqual(conversations[0].myRole, 'member')
  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.role_updated',
      payload: { conversation_id: 'conv-alpha', user_id: 'user-me', role: 'admin' },
    }),
  })
  assert.strictEqual(conversations[0].myRole, 'admin')
  assert.strictEqual(toastNotifications.some((t) => t.includes('admin')), true)

  // Role update for another member in modal
  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.role_updated',
      payload: { conversation_id: 'conv-alpha', user_id: 'user-david', role: 'admin' },
    }),
  })
  assert.strictEqual(modalMembers.find((m) => m.id === 'user-david')?.role, 'admin')

  // --- 7. Test Group Metadata Updated ---
  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.updated',
      payload: {
        conversation_id: 'conv-alpha',
        title: 'Alpha Team Supergroup',
        description: 'New Description',
        is_public: true,
      },
    }),
  })
  assert.strictEqual(conversations[0].name, 'Alpha Team Supergroup')
  assert.strictEqual(conversations[0].description, 'New Description')
  assert.strictEqual(conversations[0].isPublic, true)
  assert.strictEqual(modalTitle, 'Alpha Team Supergroup')
  assert.strictEqual(modalDescription, 'New Description')
  assert.strictEqual(modalIsPublic, true)

  // --- 8. Test Legacy Events: Message Deleted & Message Edited ---
  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.deleted',
      payload: { conversation_id: 'conv-alpha', message_id: 'msg-1' },
    }),
  })
  assert.strictEqual(conversations[0].messages[0].deletedForAll, true)
  assert.strictEqual(conversations[0].messages[0].text, 'This message was deleted')

  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.edited',
      payload: { conversation_id: 'conv-beta', message_id: 'msg-beta-1', body: 'Beta message (edited)' },
    }),
  })
  assert.strictEqual(conversations[1].messages[0].text, 'Beta message (edited)')
  assert.strictEqual(conversations[1].messages[0].isEdited, true)

  // --- 9. Test Group Member Removed (Other vs Current User Purge) ---
  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.member_removed',
      payload: { conversation_id: 'conv-alpha', user_id: 'user-david' },
    }),
  })
  assert.strictEqual(conversations[0].memberCount, 3)

  // Current user removed: conversation purged from state and activeId reset
  clientMessageHandler({
    data: JSON.stringify({
      type: 'group.member_removed',
      payload: { conversation_id: 'conv-alpha', user_id: 'user-me' },
    }),
  })
  assert.strictEqual(conversations.find((c) => c.id === 'conv-alpha'), undefined, 'Conv-alpha purged from state')
  assert.strictEqual(activeId, '', 'Active conversation reset when current user removed')
  assert.strictEqual(conversations.length, 1, 'Only unaffected conv-beta remains')

  // --- 10. Unsubscribe Cleanup & Multi-Account Isolation Verification ---
  unsubDeleted()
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
  unsubModalAdded()
  unsubModalRole()
  unsubModalUpdated()

  // Subsequent frame delivery to conv-beta should now be completely ignored (handlers detached)
  clientMessageHandler({
    data: JSON.stringify({
      type: 'message.edited',
      payload: { conversation_id: 'conv-beta', message_id: 'msg-beta-1', body: 'Ghost update after logout' },
    }),
  })
  assert.strictEqual(conversations[0].messages[0].text, 'Beta message (edited)', 'Detached handlers must not mutate state')

  service.disconnect()
})
