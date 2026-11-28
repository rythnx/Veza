import React from 'react'
import {
  ArrowLeft,
  Search,
  Shield,
  MoreVertical,
  Pin,
  X,
  Users,
} from 'lucide-react'
import { Avatar } from '../../components/ui/Avatar'
import { VerifiedBadge } from '../../components/ui/VerifiedBadge'
import type { Message } from '../../types/models'

export interface ChatHeaderProps {
  conversation: {
    id: number | string
    name: string
    initials: string
    color: string
    online: boolean
    isVerified?: boolean
    avatarUrl?: string
    typing?: boolean
    isGroup?: boolean
    disappearingDuration?: number
  }
  detailsOpen: boolean
  pinnedMessages?: Message[]
  onBack: () => void
  onToggleDetails: () => void
  onSearchChat?: () => void
  onSecurityClick?: () => void
  onScrollToMessage?: (messageId: string | number) => void
  onUnpinMessage?: (messageId: string | number) => void
}

export const ChatHeader: React.FC<ChatHeaderProps> = ({
  conversation,
  detailsOpen,
  pinnedMessages,
  onBack,
  onToggleDetails,
  onSearchChat,
  onSecurityClick,
  onScrollToMessage,
  onUnpinMessage,
}) => {
  const formatTimerBadge = (seconds?: number): string | null => {
    if (!seconds || seconds <= 0) return null
    if (seconds === 30) return '30s'
    if (seconds === 3600) return '1h'
    if (seconds === 86400) return '24h'
    if (seconds === 604800) return '7d'
    if (seconds < 3600) return `${Math.round(seconds / 60)}m`
    return `${Math.round(seconds / 3600)}h`
  }

  const timerBadge = formatTimerBadge(conversation.disappearingDuration)
  const activePin = pinnedMessages && pinnedMessages.length > 0 ? pinnedMessages[0] : null

  return (
    <div className="flex flex-col shrink-0 select-none z-20">
      <header className="chat-header h-[62px] px-4 bg-[#100E0C]/75 backdrop-blur-xl border-b border-[rgba(200,184,154,0.12)] flex items-center justify-between">
        <div className="flex items-center gap-3 min-w-0">
          <button
            type="button"
            className="chat-back-btn md:hidden p-1.5 -ml-1 text-[#827E76] hover:text-[#F2EFE8] rounded-lg transition-colors"
            aria-label="Back to conversations"
            onClick={onBack}
          >
            <ArrowLeft size={20} />
          </button>

          <button
            type="button"
            className="flex items-center gap-3 text-left hover:opacity-90 transition-opacity min-w-0"
            onClick={onToggleDetails}
            aria-label={`View details for ${conversation.name}`}
            title="View contact info"
          >
            <Avatar
              name={conversation.name}
              initials={conversation.initials}
              avatarUrl={conversation.avatarUrl}
              color={conversation.color}
              online={conversation.online}
              size="md"
            />
            <div className="flex flex-col min-w-0">
              <div className="flex items-center gap-1.5 truncate">
                <span className="text-sm font-medium text-[#F2EFE8] truncate">
                  {conversation.name}
                </span>
                {conversation.isGroup && (
                  <span className="text-[10px] text-[#DEC9B2] px-1.5 py-0.2 rounded bg-[rgba(200,184,154,0.12)]">
                    Group
                  </span>
                )}
                {(conversation.isVerified || conversation.name === 'VEZA') && (
                  <VerifiedBadge size={14} />
                )}
                {timerBadge && (
                  <span className="text-[10px] font-mono text-[#DEC9B2] px-1.5 py-0.5 rounded bg-[rgba(200,184,154,0.12)] border border-[rgba(200,184,154,0.2)]">
                    {timerBadge}
                  </span>
                )}
              </div>
              <span className="text-xs truncate">
                {conversation.typing ? (
                  <span className="text-[#C8B89A] font-medium animate-pulse">typing...</span>
                ) : conversation.isGroup ? (
                  <span className="text-[#77736B] flex items-center gap-1">
                    <Users size={11} />
                    <span>Group conversation</span>
                  </span>
                ) : conversation.online ? (
                  <span className="text-[#34C759] flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#34C759]" />
                    <span>Online</span>
                  </span>
                ) : (
                  <span className="text-[#77736B]">Last seen recently</span>
                )}
              </span>
            </div>
          </button>
        </div>

        <div className="flex items-center gap-1 text-[#827E76]">
          {onSearchChat && (
            <button
              type="button"
              className="p-2 rounded-xl hover:text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
              aria-label="Search conversation"
              onClick={onSearchChat}
              title="Search in conversation"
            >
              <Search size={18} />
            </button>
          )}

          <button
            type="button"
            className="p-2 rounded-xl text-[#C8B89A] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
            aria-label="End-to-End Encryption verified"
            onClick={onSecurityClick}
            title="E2EE Active & Verified (X25519 + Poly1305)"
          >
            <Shield size={18} />
          </button>

          <button
            type="button"
            className={`p-2 rounded-xl hover:text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors ${
              detailsOpen ? 'bg-[rgba(200,184,154,0.16)] text-[#F2EFE8]' : ''
            }`}
            aria-label={detailsOpen ? 'Close details panel' : 'Open details panel'}
            onClick={onToggleDetails}
            title="Conversation details"
          >
            <MoreVertical size={18} />
          </button>
        </div>
      </header>

      {/* Pinned Messages Bar */}
      {activePin && (
        <div className="pinned-bar h-9 px-4 bg-[rgba(24,20,16,0.85)] backdrop-blur-md border-b border-[rgba(200,184,154,0.12)] flex items-center justify-between text-xs animate-in fade-in">
          <button
            type="button"
            onClick={() => onScrollToMessage && onScrollToMessage(activePin.id)}
            className="flex items-center gap-2 truncate text-left hover:text-[#F2EFE8] text-[#DEC9B2] min-w-0"
          >
            <Pin size={13} className="shrink-0 text-[#DEC9B2]" />
            <span className="font-semibold text-[#DEC9B2]">Pinned:</span>
            <span className="text-[#9C978E] truncate text-[11px]">
              {activePin.text || (activePin.attachment ? 'Attachment' : 'Message')}
            </span>
            {pinnedMessages && pinnedMessages.length > 1 && (
              <span className="text-[10px] text-[#77736B] font-mono shrink-0">
                +{pinnedMessages.length - 1}
              </span>
            )}
          </button>

          {onUnpinMessage && (
            <button
              type="button"
              onClick={() => onUnpinMessage(activePin.id)}
              className="p-1 rounded text-[#77736B] hover:text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
              title="Unpin message"
            >
              <X size={13} />
            </button>
          )}
        </div>
      )}
    </div>
  )
}
export default ChatHeader
