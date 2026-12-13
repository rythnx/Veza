import React, { useRef, useState, useEffect } from 'react'
import {
  Smile,
  Send,
  Paperclip,
  ImageIcon,
  FileText,
  X,
  Mic,
  Flame,
  Check,
  Trash2,
  Pencil,
  Reply,
} from 'lucide-react'
import type { Message } from '../../types/models'
import { VoiceRecorder } from '../../utils/voiceRecorder'
import { UploadProgressBar } from '../../components/ui/UploadProgressBar'
import type { UploadProgressState } from '../../utils/uploadTracker'

export interface MessageComposerProps {
  contactName: string
  draft: string
  onDraftChange: (value: string) => void
  onSend: (overrideText?: string) => void
  onAttachFile: (file: File) => void
  onAttachImage: (file: File) => void
  replyingTo?: Message | null
  onCancelReply?: () => void
  editingMessage?: Message | null
  onCancelEdit?: () => void
  onSendVoice?: (blob: Blob, duration: number, waveform: number[]) => void
  onAttachViewOnce?: (file: File) => void
  uploadProgress?: UploadProgressState | null
  onCancelUpload?: () => void
  onRetryUpload?: () => void
  disabled?: boolean
  disabledReason?: string
}

export function MessageComposer({
  contactName,
  draft,
  onDraftChange,
  onSend,
  onAttachFile,
  onAttachImage,
  replyingTo,
  onCancelReply,
  editingMessage,
  onCancelEdit,
  onSendVoice,
  onAttachViewOnce,
  uploadProgress,
  onCancelUpload,
  onRetryUpload,
  disabled = false,
  disabledReason,
}: MessageComposerProps) {
  const [localText, setLocalText] = useState(draft)
  const isInternalChange = useRef(false)
  const [emojiOpen, setEmojiOpen] = useState(false)
  const [attachMenuOpen, setAttachMenuOpen] = useState(false)
  const [isRecording, setIsRecording] = useState(false)
  const [recordSeconds, setRecordSeconds] = useState(0)
  const [audioLevel, setAudioLevel] = useState(0.1)

  const fileInputRef = useRef<HTMLInputElement>(null)
  const imageInputRef = useRef<HTMLInputElement>(null)
  const viewOnceInputRef = useRef<HTMLInputElement>(null)
  const textareaRef = useRef<HTMLTextAreaElement>(null)
  const recorderRef = useRef<VoiceRecorder | null>(null)

  const emojiList = ['✨', '❤️', '😊', '👍', '🙏', '🙌', '🌙', '🔥', '👏', '💭', '☕', '💡', '🎉', '🍂', '🤍', '🕊️']

  // Sync from parent draft (e.g. chat switch, cleared after send, external update)
  useEffect(() => {
    if (!isInternalChange.current) {
      setLocalText(draft)
    }
    isInternalChange.current = false
  }, [draft])

  // Debounce notification to parent to avoid full-app re-render on every keystroke
  useEffect(() => {
    const timer = setTimeout(() => {
      if (localText !== draft) {
        onDraftChange(localText)
      }
    }, 200)
    return () => clearTimeout(timer)
  }, [localText, draft, onDraftChange])

  useEffect(() => {
    return () => {
      if (recorderRef.current) {
        recorderRef.current.cancel()
        recorderRef.current = null
      }
    }
  }, [])

  const handleSend = () => {
    const textToSend = localText.trim()
    if (!textToSend) return
    isInternalChange.current = true
    setLocalText('')
    onDraftChange('')
    onSend(textToSend)
  }

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleSend()
    }
  }

  // Voice recording controls
  const startRecording = async () => {
    try {
      const rec = new VoiceRecorder()
      recorderRef.current = rec
      rec.onTimeUpdate = (secs) => setRecordSeconds(secs)
      rec.onLevelUpdate = (lvl) => setAudioLevel(lvl)
      await rec.start()
      setIsRecording(true)
      setRecordSeconds(0)
    } catch (err) {
      console.warn('Microphone start error:', err)
      alert('Could not access microphone. Please verify browser permissions.')
    }
  }

  const cancelRecording = () => {
    if (recorderRef.current) {
      recorderRef.current.cancel()
      recorderRef.current = null
    }
    setIsRecording(false)
    setRecordSeconds(0)
  }

  const finishRecording = async () => {
    if (!recorderRef.current) return
    try {
      const res = await recorderRef.current.stop()
      setIsRecording(false)
      setRecordSeconds(0)
      recorderRef.current = null
      if (onSendVoice) {
        onSendVoice(res.blob, res.duration, res.waveform)
      }
    } catch (err) {
      console.warn('Voice recording stop error:', err)
      setIsRecording(false)
      setRecordSeconds(0)
    }
  }

  return (
    <div className="composer-wrapper relative p-3 md:p-4 bg-[#100E0C]/75 backdrop-blur-xl border-t border-[rgba(200,184,154,0.12)] flex flex-col gap-2">
      {/* Real-time Upload Progress Bar */}
      {uploadProgress && (
        <UploadProgressBar
          progress={uploadProgress}
          onCancel={onCancelUpload}
          onRetry={onRetryUpload}
        />
      )}

      {/* Quoted Reply Banner */}
      {replyingTo && (
        <div className="flex items-center justify-between px-3.5 py-2 rounded-xl bg-[rgba(24,20,16,0.85)] border-l-2 border-[#DEC9B2] border-t border-r border-b border-[rgba(200,184,154,0.12)] text-xs animate-in fade-in slide-in-from-bottom-1">
          <div className="flex items-center gap-2 min-w-0">
            <Reply size={14} className="text-[#DEC9B2] shrink-0" />
            <div className="flex flex-col min-w-0 text-left">
              <span className="font-semibold text-[#DEC9B2]">
                Replying to {replyingTo.mine ? 'yourself' : contactName}
              </span>
              <span className="text-[#9C978E] truncate text-[11px]">{replyingTo.text}</span>
            </div>
          </div>
          {onCancelReply && (
            <button
              type="button"
              onClick={onCancelReply}
              className="p-1 rounded-lg text-[#827E76] hover:text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
              title="Cancel reply"
            >
              <X size={14} />
            </button>
          )}
        </div>
      )}

      {/* Editing Message Banner */}
      {editingMessage && (
        <div className="flex items-center justify-between px-3.5 py-2 rounded-xl bg-[rgba(24,20,16,0.85)] border-l-2 border-[#C8B89A] border-t border-r border-b border-[rgba(200,184,154,0.12)] text-xs animate-in fade-in slide-in-from-bottom-1">
          <div className="flex items-center gap-2 min-w-0">
            <Pencil size={14} className="text-[#C8B89A] shrink-0" />
            <div className="flex flex-col min-w-0 text-left">
              <span className="font-semibold text-[#C8B89A]">Editing message</span>
              <span className="text-[#9C978E] truncate text-[11px]">{editingMessage.text}</span>
            </div>
          </div>
          {onCancelEdit && (
            <button
              type="button"
              onClick={onCancelEdit}
              className="p-1 rounded-lg text-[#827E76] hover:text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
              title="Cancel edit"
            >
              <X size={14} />
            </button>
          )}
        </div>
      )}

      {/* Attachment Popover */}
      {attachMenuOpen && (
        <div
          className="absolute bottom-16 right-16 p-2 rounded-2xl bg-[rgba(20,18,15,0.85)] backdrop-blur-xl border border-[rgba(200,184,154,0.18)] shadow-2xl flex flex-col gap-1 z-30 min-w-[190px]"
          role="dialog"
          aria-label="Attachment options"
        >
          <button
            type="button"
            className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-xs font-medium text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
            onClick={() => {
              setAttachMenuOpen(false)
              imageInputRef.current?.click()
            }}
          >
            <ImageIcon size={16} className="text-[#C8B89A]" />
            <span>Photo or image</span>
          </button>
          <button
            type="button"
            className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-xs font-medium text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
            onClick={() => {
              setAttachMenuOpen(false)
              fileInputRef.current?.click()
            }}
          >
            <FileText size={16} className="text-[#C8B89A]" />
            <span>Document or file</span>
          </button>
          {onAttachViewOnce && (
            <button
              type="button"
              className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-xs font-medium text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors border-t border-[rgba(200,184,154,0.08)] pt-2"
              onClick={() => {
                setAttachMenuOpen(false)
                viewOnceInputRef.current?.click()
              }}
            >
              <Flame size={16} className="text-[#DEC9B2]" />
              <div className="flex flex-col text-left">
                <span>View Once media</span>
                <span className="text-[10px] text-[#DEC9B2]">Photo or video expires after 1 view</span>
              </div>
            </button>
          )}
        </div>
      )}

      {/* Emoji Popover */}
      {emojiOpen && (
        <div
          className="absolute bottom-16 left-4 p-3 rounded-2xl bg-[rgba(20,18,15,0.85)] backdrop-blur-xl border border-[rgba(200,184,154,0.18)] shadow-2xl z-30 w-[240px]"
          role="dialog"
          aria-label="Emoji picker"
        >
          <div className="flex items-center justify-between pb-2 mb-2 border-b border-[rgba(200,184,154,0.12)] text-xs text-[#827E76]">
            <span>Quick emoji</span>
            <button
              type="button"
              className="p-1 rounded hover:text-[#F2EFE8]"
              aria-label="Close emoji"
              onClick={() => setEmojiOpen(false)}
            >
              <X size={14} />
            </button>
          </div>
          <div className="grid grid-cols-4 gap-2">
            {emojiList.map((emoji) => (
              <button
                key={emoji}
                type="button"
                className="w-10 h-10 rounded-xl hover:bg-[rgba(200,184,154,0.08)] flex items-center justify-center text-lg transition-transform active:scale-90"
                onClick={() => {
                  const newText = localText + emoji
                  isInternalChange.current = true
                  setLocalText(newText)
                  onDraftChange(newText)
                  textareaRef.current?.focus()
                }}
              >
                {emoji}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Hidden file inputs */}
      <input
        ref={fileInputRef}
        type="file"
        className="hidden"
        style={{ display: 'none' }}
        onChange={(e) => {
          const file = e.target.files?.[0]
          if (file) onAttachFile(file)
          e.target.value = ''
        }}
      />
      <input
        ref={imageInputRef}
        type="file"
        accept="image/*,video/*"
        className="hidden"
        style={{ display: 'none' }}
        onChange={(e) => {
          const file = e.target.files?.[0]
          if (file) onAttachImage(file)
          e.target.value = ''
        }}
      />
      <input
        ref={viewOnceInputRef}
        type="file"
        accept="image/*,video/*"
        className="hidden"
        style={{ display: 'none' }}
        onChange={(e) => {
          const file = e.target.files?.[0]
          if (file && onAttachViewOnce) onAttachViewOnce(file)
          e.target.value = ''
        }}
      />

      {/* Active Voice Recording Bar */}
      {disabled ? (
        <div
          className="composer-disabled-banner flex items-center justify-center gap-2 px-4 py-3 rounded-2xl bg-[rgba(24,23,22,0.75)] border border-[rgba(200,184,154,0.16)] text-xs text-[#A39B93] text-center"
          role="status"
          aria-live="polite"
        >
          <span>{disabledReason || 'Messaging is currently unavailable in this conversation.'}</span>
        </div>
      ) : isRecording ? (
        <div className="composer-pill flex items-center justify-between p-2 px-4 bg-[rgba(24,20,16,0.92)] border border-[rgba(200,184,154,0.25)] rounded-full shadow-lg animate-in fade-in">
          <div className="flex items-center gap-3">
            <span className="w-2.5 h-2.5 rounded-full bg-[#FF453A] animate-ping" />
            <span className="text-xs font-mono font-semibold text-[#F2EFE8]">
              {Math.floor(recordSeconds / 60)}:{String(recordSeconds % 60).padStart(2, '0')}
            </span>
            <div className="flex items-center gap-0.5 h-4 px-2">
              {[0.3, 0.6, 0.9, 0.5, 0.8, 0.4].map((v, idx) => (
                <span
                  key={idx}
                  className="w-0.5 rounded-full bg-[#DEC9B2] transition-all duration-75"
                  style={{
                    height: `${Math.max(4, Math.round(v * audioLevel * 18))}px`,
                  }}
                />
              ))}
            </div>
            <span className="text-[11px] text-[#77736B] hidden sm:inline">Recording voice note...</span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={cancelRecording}
              className="p-2 rounded-full text-[#FF453A] hover:bg-[#FF453A]/10 transition-colors"
              title="Cancel recording"
            >
              <Trash2 size={16} />
            </button>
            <button
              type="button"
              onClick={finishRecording}
              className="w-9 h-9 rounded-full bg-[#DEC9B2] text-[#14110E] hover:bg-[#EAD8C3] active:scale-95 transition-all flex items-center justify-center shadow-md"
              title="Send voice note"
            >
              <Check size={16} strokeWidth={2.5} />
            </button>
          </div>
        </div>
      ) : (
        /* The Composer Row */
        <div className="composer-pill flex items-center gap-2 p-1.5 pl-3 bg-[rgba(24,23,22,0.85)] border border-[rgba(200,184,154,0.16)] rounded-full focus-within:border-[#C8B89A]/60 transition-colors shadow-inner">
          {/* Emoji Button on Left */}
          <button
            type="button"
            className={`p-2 rounded-full text-[#827E76] hover:text-[#DEC9B2] hover:bg-[#24211E] transition-colors shrink-0 ${
              emojiOpen ? 'text-[#DEC9B2]' : ''
            }`}
            aria-label="Choose emoji"
            onClick={() => {
              setEmojiOpen(!emojiOpen)
              setAttachMenuOpen(false)
            }}
            title="Emoji"
          >
            <Smile size={20} />
          </button>

          {/* Text Area */}
          <textarea
            ref={textareaRef}
            className="composer-input flex-1 max-h-32 bg-transparent text-sm text-[#F2EFE8] placeholder-[#77736B] focus:outline-none resize-none py-2 px-1"
            aria-label={`Message ${contactName}`}
            placeholder={editingMessage ? 'Edit your message...' : 'Message...'}
            value={localText}
            onChange={(e) => {
              isInternalChange.current = true
              setLocalText(e.target.value)
            }}
            onKeyDown={handleKeyDown}
            rows={1}
          />

          {/* Paperclip on Right */}
          <button
            type="button"
            className={`p-2 rounded-full text-[#827E76] hover:text-[#DEC9B2] hover:bg-[#24211E] transition-colors shrink-0 ${
              attachMenuOpen ? 'text-[#DEC9B2]' : ''
            }`}
            aria-label="Add attachment"
            onClick={() => {
              setAttachMenuOpen(!attachMenuOpen)
              setEmojiOpen(false)
            }}
            title="Attach file, photo or view-once media"
          >
            <Paperclip size={20} />
          </button>

          {/* Champagne Send / Voice Button */}
          {localText.trim() ? (
            <button
              type="button"
              className="composer-send-btn w-10 h-10 rounded-full bg-[#DEC9B2] text-[#141311] hover:bg-[#E5D4BE] active:scale-95 flex items-center justify-center transition-all shrink-0 shadow-md shadow-[#C8B89A]/10"
              aria-label="Send message"
              onClick={handleSend}
              title="Send (Enter)"
            >
              <Send size={17} className="-rotate-45 -mr-0.5 mt-0.5" />
            </button>
          ) : (
            <button
              type="button"
              className="w-10 h-10 rounded-full bg-[rgba(200,184,154,0.12)] text-[#DEC9B2] hover:bg-[rgba(200,184,154,0.22)] active:scale-95 flex items-center justify-center transition-all shrink-0 border border-[rgba(200,184,154,0.2)]"
              aria-label="Record voice message"
              onClick={startRecording}
              title="Record voice message"
            >
              <Mic size={18} />
            </button>
          )}
        </div>
      )}
    </div>
  )
}
export default MessageComposer
