import { useState } from 'react'
import { X, User, Image, Bell, CheckCheck, Ban, Shield, ChevronRight, KeyRound, Sparkles, Users } from 'lucide-react'
import { Avatar } from '../../components/ui/Avatar'
import { Toggle } from '../../components/ui/Toggle'
import { VerifySafetyNumberModal } from '../crypto/VerifySafetyNumberModal'
import { usersService } from '../../services/serviceRegistry'

export interface ChatDetailsPanelProps {
  conversation: {
    id: number | string
    name: string
    initials: string
    color: string
    online: boolean
    avatarUrl?: string
    userId?: string
    isGroup?: boolean
  }
  open: boolean
  onClose: () => void
  onViewProfile: () => void
  onViewMedia: () => void
  onNotice: (msg: string) => void
  currentUserId?: string
  disappearingDuration?: number
  onSetDisappearingDuration?: (duration: number) => void
  onOpenGroupSettings?: () => void
}

export function ChatDetailsPanel({
  conversation,
  open,
  onClose,
  onViewProfile,
  onViewMedia,
  onNotice,
  currentUserId = '',
  disappearingDuration = 0,
  onSetDisappearingDuration,
  onOpenGroupSettings,
}: ChatDetailsPanelProps) {
  const [notifications, setNotifications] = useState<boolean>(() => {
    if (typeof window !== 'undefined' && window.localStorage) {
      const stored = localStorage.getItem(`veza_chat_notifications_${conversation.id}`)
      if (stored !== null) return stored === 'true'
    }
    return true
  })
  const [readReceipts, setReadReceipts] = useState<boolean>(() => {
    if (typeof window !== 'undefined' && window.localStorage) {
      const stored = localStorage.getItem(`veza_chat_read_receipts_${conversation.id}`)
      if (stored !== null) return stored === 'true'
    }
    return true
  })
  const [verifySafetyModalOpen, setVerifySafetyModalOpen] = useState(false)
  const [isBlocking, setIsBlocking] = useState(false)

  if (!open) return null

  const contactId = conversation.userId || String(conversation.id)

  const handleBlockContact = async () => {
    if (conversation.isGroup || isBlocking) return
    const confirmed = typeof window !== 'undefined'
      ? window.confirm(`Are you sure you want to block ${conversation.name}? They will no longer be able to message you.`)
      : true
    if (!confirmed) return

    setIsBlocking(true)
    try {
      await usersService.blockUser(contactId)
      onNotice(`${conversation.name} blocked`)
      onClose()
    } catch (err: unknown) {
      onNotice(err instanceof Error ? err.message : 'Failed to block contact')
    } finally {
      setIsBlocking(false)
    }
  }

  return (
    <aside className="chat-details-panel" aria-label="Conversation details">
      <div className="details-header">
        <span className="details-header-title">Details</span>
        <button
          className="details-close-btn"
          aria-label="Close details panel"
          onClick={onClose}
        >
          <X size={18} />
        </button>
      </div>

      <div className="details-content">
        <div className="details-profile-hero">
          <Avatar
            name={conversation.name}
            initials={conversation.initials}
            avatarUrl={conversation.avatarUrl}
            color={conversation.color}
            online={conversation.online}
            size="xl"
          />
          <h2 className="details-name">{conversation.name}</h2>
          <span className="details-status">
            {conversation.online ? 'Online' : 'Offline'}
          </span>
        </div>

        <div className="details-menu-card">
          {conversation.isGroup && onOpenGroupSettings && (
            <button
              type="button"
              className="details-menu-item"
              onClick={onOpenGroupSettings}
            >
              <span className="details-item-left">
                <Users size={18} className="details-item-icon text-[#DEC9B2]" />
                <span>Group Members & Settings</span>
              </span>
              <ChevronRight size={16} className="details-item-chevron" />
            </button>
          )}

          {!conversation.isGroup && (
            <button
              type="button"
              className="details-menu-item"
              onClick={onViewProfile}
            >
              <span className="details-item-left">
                <User size={18} className="details-item-icon" />
                <span>Profile</span>
              </span>
              <ChevronRight size={16} className="details-item-chevron" />
            </button>
          )}

          <button
            type="button"
            className="details-menu-item"
            onClick={onViewMedia}
          >
            <span className="details-item-left">
              <Image size={18} className="details-item-icon" />
              <span>Media & Files</span>
            </span>
            <ChevronRight size={16} className="details-item-chevron" />
          </button>

          <button
            type="button"
            className="details-menu-item"
            onClick={() => setVerifySafetyModalOpen(true)}
          >
            <span className="details-item-left">
              <KeyRound size={18} className="details-item-icon text-[#C8B89A]" />
              <span>Verify Safety Number</span>
            </span>
            <ChevronRight size={16} className="details-item-chevron" />
          </button>

          <div className="details-menu-item">
            <span className="details-item-left">
              <Bell size={18} className="details-item-icon" />
              <span>Notifications</span>
            </span>
            <Toggle
              checked={notifications}
              onChange={(val) => {
                setNotifications(val)
                if (typeof window !== 'undefined' && window.localStorage) {
                  localStorage.setItem(`veza_chat_notifications_${conversation.id}`, String(val))
                }
                onNotice(val ? 'Notifications enabled' : 'Notifications muted')
              }}
              label="Notifications"
            />
          </div>

          <div className="details-menu-item">
            <span className="details-item-left">
              <CheckCheck size={18} className="details-item-icon" />
              <span>Read receipts</span>
            </span>
            <Toggle
              checked={readReceipts}
              onChange={(val) => {
                setReadReceipts(val)
                if (typeof window !== 'undefined' && window.localStorage) {
                  localStorage.setItem(`veza_chat_read_receipts_${conversation.id}`, String(val))
                }
                onNotice(val ? 'Read receipts enabled' : 'Read receipts disabled')
              }}
              label="Read receipts"
            />
          </div>

          {onSetDisappearingDuration && (
            <div className="details-menu-item">
              <span className="details-item-left">
                <Sparkles size={18} className="details-item-icon text-[#DEC9B2]" />
                <span>Disappearing messages</span>
              </span>
              <select
                aria-label="Disappearing messages timer"
                className="bg-[rgba(26,20,16,0.9)] border border-[rgba(200,184,154,0.2)] rounded-lg px-2 py-1 text-xs text-[#DEC9B2] focus:outline-none"
                value={disappearingDuration}
                onChange={(e) => {
                  const val = Number(e.target.value)
                  onSetDisappearingDuration(val)
                  onNotice(val === 0 ? 'Disappearing messages turned off' : `Disappearing messages set to ${e.target.options[e.target.selectedIndex].text}`)
                }}
              >
                <option value={0}>Off</option>
                <option value={30}>30 seconds</option>
                <option value={3600}>1 hour</option>
                <option value={86400}>24 hours</option>
                <option value={604800}>7 days</option>
              </select>
            </div>
          )}

          {!conversation.isGroup && (
            <button
              type="button"
              className="details-menu-item is-danger"
              disabled={isBlocking}
              onClick={handleBlockContact}
            >
              <span className="details-item-left">
                <Ban size={18} className="details-item-icon" />
                <span>{isBlocking ? 'Blocking...' : 'Block contact'}</span>
              </span>
              <ChevronRight size={16} className="details-item-chevron" />
            </button>
          )}
        </div>

        <div className="details-privacy-card">
          <Shield size={16} className="details-shield-icon" />
          <div className="details-privacy-copy">
            {conversation.isGroup ? (
              <>
                <strong>Group Chat (E2EE Not Yet Implemented)</strong>
                <span>Direct 1-on-1 text messages are end-to-end encrypted. Sending messages in group conversations is disabled until multi-recipient group E2EE is implemented.</span>
              </>
            ) : (
              <>
                <strong>End-to-End Encrypted</strong>
                <span>Messages are end-to-end encrypted with X25519 &amp; XChaCha20-Poly1305. Media attachments are streamed over TLS 1.3 to your sovereign Google Drive.</span>
              </>
            )}
          </div>
        </div>
      </div>

      <VerifySafetyNumberModal
        isOpen={verifySafetyModalOpen}
        onClose={() => setVerifySafetyModalOpen(false)}
        currentUserId={currentUserId}
        contactId={contactId}
        contactName={conversation.name}
        onNotice={onNotice}
      />
    </aside>
  )
}
