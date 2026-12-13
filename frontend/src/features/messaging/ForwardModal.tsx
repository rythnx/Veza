import React, { useState } from 'react'
import { Forward, X, Search, Check, AlertCircle } from 'lucide-react'
import { Dialog } from '../../components/ui/Dialog'
import { Avatar } from '../../components/ui/Avatar'
import type { Conversation, Message } from '../../types/models'
import { messagingService } from '../../services/serviceRegistry'

export interface ForwardModalProps {
  isOpen: boolean
  message: Message | null
  conversations: Conversation[]
  onClose: () => void
  onForwardSuccess?: (targetConvId: string | number) => void
}

export const ForwardModal: React.FC<ForwardModalProps> = ({
  isOpen,
  message,
  conversations,
  onClose,
  onForwardSuccess,
}) => {
  const [search, setSearch] = useState('')
  const [selectedConvId, setSelectedConvId] = useState<string | number | null>(null)
  const [forwarding, setForwarding] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (!isOpen || !message) return null

  const filtered = conversations.filter((c) =>
    c.name.toLowerCase().includes(search.trim().toLowerCase())
  )

  const isViewOnceBlocked = Boolean(message.isViewOnce || message.attachmentDetails?.isViewOnce)

  const handleForward = async () => {
    if (!selectedConvId) return
    if (isViewOnceBlocked) {
      setError('View-once media cannot be forwarded')
      return
    }
    setForwarding(true)
    setError(null)
    try {
      await messagingService.forwardMessage(selectedConvId, message)
      if (onForwardSuccess) {
        onForwardSuccess(selectedConvId)
      }
      onClose()
    } catch (err) {
      console.error('Failed to forward message:', err)
      setError(err instanceof Error ? err.message : 'Failed to forward message')
    } finally {
      setForwarding(false)
    }
  }

  return (
    <Dialog isOpen={isOpen} onClose={onClose} title="Forward Message">
      <div className="flex flex-col gap-4 p-1">
        {/* Quoted Message Preview */}
        <div className="p-3 rounded-xl bg-[rgba(24,20,16,0.7)] border-l-2 border-[#DEC9B2] border-t border-r border-b border-[rgba(200,184,154,0.1)] text-xs">
          <div className="text-[11px] font-semibold text-[#DEC9B2] mb-1 flex items-center gap-1.5">
            <Forward size={13} />
            <span>Forwarding message from {message.mine ? 'You' : 'Contact'}</span>
          </div>
          <p className="text-[#F2EFE8] line-clamp-2 italic">{message.text || 'Attachment'}</p>
        </div>

        {isViewOnceBlocked && (
          <div className="p-2.5 rounded-xl bg-[#FF453A]/10 border border-[#FF453A]/25 text-xs text-[#FF453A] flex items-center gap-2">
            <AlertCircle size={14} />
            <span>View-once media cannot be forwarded</span>
          </div>
        )}

        {error && (
          <div className="p-2.5 rounded-xl bg-[#FF453A]/10 border border-[#FF453A]/25 text-xs text-[#FF453A] flex items-center gap-2">
            <AlertCircle size={14} />
            <span>{error}</span>
          </div>
        )}

        {/* Search */}
        <div className="relative">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#77736B]" />
          <input
            type="text"
            placeholder="Search conversations..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-9 pr-8 py-2 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.14)] text-xs text-[#F2EFE8] placeholder-[#77736B] focus:border-[#C8B89A] focus:outline-none"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#77736B] hover:text-[#F2EFE8]"
            >
              <X size={13} />
            </button>
          )}
        </div>

        {/* Conversation List */}
        <div className="max-h-60 overflow-y-auto space-y-1 pr-1">
          {filtered.length === 0 ? (
            <div className="py-6 text-center text-xs text-[#77736B]">No conversations found</div>
          ) : (
            filtered.map((c) => {
              const isSelected = selectedConvId === c.id
              return (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => setSelectedConvId(c.id)}
                  className={`w-full flex items-center justify-between p-2.5 rounded-xl transition-all ${
                    isSelected
                      ? 'bg-[rgba(200,184,154,0.18)] border border-[rgba(200,184,154,0.3)] text-[#F2EFE8]'
                      : 'hover:bg-[rgba(200,184,154,0.06)] text-[#B0ACA3]'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Avatar
                      name={c.name}
                      initials={c.initials}
                      avatarUrl={c.avatarUrl}
                      color={c.color}
                      size="sm"
                    />
                    <div className="flex flex-col text-left min-w-0">
                      <span className="text-xs font-medium text-[#F2EFE8] truncate">{c.name}</span>
                      <span className="text-[10px] text-[#77736B] truncate">{c.preview}</span>
                    </div>
                  </div>
                  {isSelected && (
                    <div className="w-5 h-5 rounded-full bg-[#DEC9B2] text-[#14110E] flex items-center justify-center shrink-0">
                      <Check size={12} strokeWidth={3} />
                    </div>
                  )}
                </button>
              )
            })
          )}
        </div>

        {/* Action Buttons */}
        <div className="flex items-center justify-end gap-2 pt-2 border-t border-[rgba(200,184,154,0.1)]">
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-1.5 rounded-xl text-xs font-medium text-[#827E76] hover:text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={!selectedConvId || forwarding || isViewOnceBlocked}
            onClick={handleForward}
            className="flex items-center gap-1.5 px-4 py-1.5 rounded-xl text-xs font-semibold text-[#14110E] bg-[#DEC9B2] hover:bg-[#EAD8C3] disabled:opacity-40 disabled:pointer-events-none transition-all shadow-sm"
          >
            <Forward size={14} />
            <span>{forwarding ? 'Encrypting & Forwarding...' : 'Forward'}</span>
          </button>
        </div>
      </div>
    </Dialog>
  )
}
export default ForwardModal
