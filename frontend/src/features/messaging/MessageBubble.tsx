import { useState, useEffect, useRef, memo } from 'react'
import {
  Check,
  CheckCheck,
  Clock,
  AlertCircle,
  Download,
  FileText,
  Loader2,
  Play,
  Pause,
  Flame,
  CornerUpRight,
  Pin,
  Smile,
  MoreHorizontal,
  Reply,
  Forward,
  Pencil,
  Trash2,
  Lock,
  ShieldAlert,
  HelpCircle,
} from 'lucide-react'
import type { Message } from '../../types/models'
import { messagingService } from '../../services/serviceRegistry'
import { Avatar } from '../../components/ui/Avatar'

export interface MessageBubbleProps {
  message: Message
  firstInGroup: boolean
  lastInGroup: boolean
  isGroup?: boolean
  onViewMedia?: (media: { url: string; name: string; size?: string; mimeType?: string; type?: 'image' | 'video' | 'file'; isViewOnce?: boolean }) => void
  onViewOnceConsumed?: (message: Message) => void
  onRetry?: (message: Message) => void
  onReply?: (message: Message) => void
  onForward?: (message: Message) => void
  onEdit?: (message: Message) => void
  onDelete?: (message: Message, scope: 'me' | 'everyone') => void
  onReact?: (message: Message, reaction: string) => void
  onPin?: (message: Message) => void
  onUnpin?: (message: Message) => void
  onScrollToMessage?: (messageId: string | number) => void
}

export const MessageBubble = memo(function MessageBubble({
  message,
  firstInGroup,
  lastInGroup,
  isGroup = false,
  onViewMedia,
  onViewOnceConsumed,
  onRetry,
  onReply,
  onForward,
  onEdit,
  onDelete,
  onReact,
  onPin,
  onUnpin,
  onScrollToMessage,
}: MessageBubbleProps) {
  const isMine = Boolean(message.mine)
  const isDeleted = Boolean(message.deletedForAll)
  const attachmentId = message.attachmentDetails?.id
  const [mediaState, setMediaState] = useState<{
    attachmentId: string | number | undefined
    url?: string
    error?: boolean
  } | null>(null)
  const [openingViewOnce, setOpeningViewOnce] = useState(false)
  const [locallyConsumed, setLocallyConsumed] = useState(false)
  const [menuOpen, setMenuOpen] = useState(false)
  const [reactionPickerOpen, setReactionPickerOpen] = useState(false)

  // Voice playback state
  const [isPlayingVoice, setIsPlayingVoice] = useState(false)
  const [voiceProgress, setVoiceProgress] = useState(0) // 0 to 1
  const [playbackSpeed, setPlaybackSpeed] = useState<number>(1)
  const [voiceCurrentTime, setVoiceCurrentTime] = useState(0)
  const audioRef = useRef<HTMLAudioElement | null>(null)

  const loadedUrl = mediaState && mediaState.attachmentId === attachmentId ? mediaState.url : undefined
  const mediaLoadError = Boolean(mediaState && mediaState.attachmentId === attachmentId && mediaState.error)
  const mediaUrl = message.attachmentDetails?.url || loadedUrl
  const shouldAutoLoadMedia = Boolean(
    message.attachment &&
      message.attachmentDetails?.id &&
      !mediaUrl &&
      !mediaLoadError &&
      !message.isViewOnce &&
      !message.viewOnceConsumed &&
      (message.attachmentDetails?.mimeType?.startsWith('image/') ||
        !message.attachmentDetails?.mimeType)
  )
  const isLoadingMedia = shouldAutoLoadMedia

  useEffect(() => {
    let isMounted = true
    if (shouldAutoLoadMedia && message.attachmentDetails) {
      const targetId = message.attachmentDetails.id
      messagingService
        .loadAttachmentUrl(message.attachmentDetails)
        .then((url) => {
          if (isMounted) {
            setMediaState({ attachmentId: targetId, url })
          }
        })
        .catch((err) => {
          console.warn('Failed to load attachment:', err)
          if (isMounted) {
            setMediaState({ attachmentId: targetId, error: true })
          }
        })
    }
    return () => {
      isMounted = false
    }
  }, [shouldAutoLoadMedia, message.attachmentDetails])

  // Clean up audio on unmount
  useEffect(() => {
    return () => {
      if (audioRef.current) {
        audioRef.current.pause()
        audioRef.current = null
      }
    }
  }, [])

  const isViewOnceMedia = Boolean(message.isViewOnce || message.attachmentDetails?.isViewOnce)
  const isViewOnceConsumed = Boolean(message.viewOnceConsumed || message.attachmentDetails?.viewOnceConsumed || locallyConsumed)
  const canForward = Boolean(onForward && !isViewOnceMedia)

  const handleOpenViewOnce = async () => {
    if (isMine || isViewOnceConsumed || openingViewOnce || !message.attachmentDetails?.id) return
    const targetId = message.attachmentDetails.id
    setOpeningViewOnce(true)
    setMediaState(null)
    try {
      const { downloadGrant } = await messagingService.consumeViewOnce(targetId)
      const url = await messagingService.loadAttachmentUrl(message.attachmentDetails, {
        viewOnceGrant: downloadGrant,
        skipCache: true,
      })
      setLocallyConsumed(true)
      onViewOnceConsumed?.(message)
      if (onViewMedia) {
        onViewMedia({
          url,
          name: message.attachmentDetails.name ?? message.text,
          size: message.attachmentDetails.size,
          mimeType: message.attachmentDetails.mimeType,
          type: message.attachmentDetails.mimeType?.startsWith('video/') ? 'video' : 'image',
          isViewOnce: true,
        })
      }
    } catch (err) {
      console.warn('Failed to open view-once attachment:', err)
      setMediaState({ attachmentId: targetId, error: true })
    } finally {
      setOpeningViewOnce(false)
    }
  }

  const handlePreview = () => {
    if (isViewOnceMedia) return
    if (mediaUrl && onViewMedia && message.attachmentDetails) {
      onViewMedia({
        url: mediaUrl,
        name: message.attachmentDetails.name ?? message.text,
        size: message.attachmentDetails.size,
        mimeType: message.attachmentDetails.mimeType,
        type: message.attachmentDetails.mimeType?.startsWith('video/') ? 'video' : 'image',
        isViewOnce: false,
      })
    }
  }

  const handleDownload = async () => {
    if (mediaUrl) {
      const a = document.createElement('a')
      a.href = mediaUrl
      a.download = message.attachmentDetails?.name ?? 'attachment'
      a.click()
    } else if (message.attachmentDetails && message.attachmentDetails.id) {
      try {
        const url = await messagingService.loadAttachmentUrl(message.attachmentDetails)
        setMediaState({ attachmentId, url })
        const a = document.createElement('a')
        a.href = url
        a.download = message.attachmentDetails.name ?? 'attachment'
        a.click()
      } catch (err) {
        console.error('Download failed:', err)
      }
    }
  }

  // Voice message player toggle
  const toggleVoicePlayback = async () => {
    if (isPlayingVoice && audioRef.current) {
      audioRef.current.pause()
      setIsPlayingVoice(false)
      return
    }

    let url = mediaUrl
    if (!url && message.attachmentDetails) {
      try {
        url = await messagingService.loadAttachmentUrl(message.attachmentDetails)
        setMediaState({ attachmentId, url })
      } catch (err) {
        console.error('Failed to load voice audio:', err)
        return
      }
    }

    if (!url) return

    if (!audioRef.current) {
      const audio = new Audio(url)
      audioRef.current = audio
      audio.playbackRate = playbackSpeed

      audio.ontimeupdate = () => {
        if (audio.duration) {
          setVoiceProgress(audio.currentTime / audio.duration)
          setVoiceCurrentTime(Math.floor(audio.currentTime))
        }
      }

      audio.onended = () => {
        setIsPlayingVoice(false)
        setVoiceProgress(0)
        setVoiceCurrentTime(0)
      }
    }

    audioRef.current.playbackRate = playbackSpeed
    audioRef.current.play().then(() => {
      setIsPlayingVoice(true)
    }).catch((e) => console.warn('Audio play error:', e))
  }

  const cyclePlaybackSpeed = () => {
    const nextSpeed = playbackSpeed === 1 ? 1.5 : playbackSpeed === 1.5 ? 2 : 1
    setPlaybackSpeed(nextSpeed)
    if (audioRef.current) {
      audioRef.current.playbackRate = nextSpeed
    }
  }

  const quickReactions = ['❤️', '👍', '🔥', '😂', '😮', '🙏']

  return (
    <div
      className={`message-row group relative ${isMine ? 'is-outgoing' : 'is-incoming'} ${
        firstInGroup ? 'is-group-start' : ''
      } ${lastInGroup ? 'is-group-end' : ''}`}
      id={`msg-${message.id}`}
    >
      <div className="message-container relative">
        {/* Hover / Long-press Action Menu Trigger */}
        {!isDeleted && (
          <div
            className={`absolute -top-3 ${
              isMine ? 'left-0 -translate-x-full pr-2' : 'right-0 translate-x-full pl-2'
            } hidden group-hover:flex items-center gap-1 z-20`}
          >
            <div className="flex items-center gap-0.5 p-1 rounded-xl bg-[rgba(24,20,16,0.85)] backdrop-blur-xl border border-[rgba(200,184,154,0.18)] shadow-lg">
              <button
                type="button"
                className="p-1 rounded-lg text-[#827E76] hover:text-[#DEC9B2] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
                title="React"
                onClick={() => setReactionPickerOpen(!reactionPickerOpen)}
              >
                <Smile size={14} />
              </button>
              {onReply && (
                <button
                  type="button"
                  className="p-1 rounded-lg text-[#827E76] hover:text-[#DEC9B2] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
                  title="Reply"
                  onClick={() => onReply(message)}
                >
                  <Reply size={14} />
                </button>
              )}
              {canForward && onForward && (
                <button
                  type="button"
                  className="p-1 rounded-lg text-[#827E76] hover:text-[#DEC9B2] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
                  title="Forward"
                  onClick={() => onForward(message)}
                >
                  <Forward size={14} />
                </button>
              )}
              <button
                type="button"
                className="p-1 rounded-lg text-[#827E76] hover:text-[#DEC9B2] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
                title="More actions"
                onClick={() => setMenuOpen(!menuOpen)}
              >
                <MoreHorizontal size={14} />
              </button>
            </div>
          </div>
        )}

        {/* Quick Reaction Picker Popover */}
        {reactionPickerOpen && onReact && (
          <div
            className={`absolute -top-10 ${
              isMine ? 'right-0' : 'left-0'
            } p-1.5 rounded-2xl bg-[rgba(24,20,16,0.92)] backdrop-blur-2xl border border-[rgba(200,184,154,0.2)] shadow-2xl flex items-center gap-1.5 z-30 animate-in fade-in zoom-in-95`}
          >
            {quickReactions.map((emoji) => (
              <button
                key={emoji}
                type="button"
                className="w-8 h-8 rounded-xl hover:bg-[rgba(200,184,154,0.12)] flex items-center justify-center text-base transition-transform active:scale-90"
                onClick={() => {
                  onReact(message, emoji)
                  setReactionPickerOpen(false)
                }}
              >
                {emoji}
              </button>
            ))}
          </div>
        )}

        {/* Extended Context Menu */}
        {menuOpen && (
          <div
            className={`absolute top-full mt-1 ${
              isMine ? 'right-0' : 'left-0'
            } p-1.5 rounded-2xl bg-[rgba(24,20,16,0.92)] backdrop-blur-2xl border border-[rgba(200,184,154,0.2)] shadow-2xl flex flex-col gap-0.5 z-30 min-w-[150px] text-xs`}
          >
            {onReply && (
              <button
                type="button"
                className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors text-left"
                onClick={() => {
                  setMenuOpen(false)
                  onReply(message)
                }}
              >
                <Reply size={14} className="text-[#C8B89A]" />
                <span>Reply</span>
              </button>
            )}
            {canForward && onForward && (
              <button
                type="button"
                className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors text-left"
                onClick={() => {
                  setMenuOpen(false)
                  onForward(message)
                }}
              >
                <Forward size={14} className="text-[#C8B89A]" />
                <span>Forward</span>
              </button>
            )}
            {message.isPinned ? (
              onUnpin && (
                <button
                  type="button"
                  className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors text-left"
                  onClick={() => {
                    setMenuOpen(false)
                    onUnpin(message)
                  }}
                >
                  <Pin size={14} className="text-[#C8B89A]" />
                  <span>Unpin</span>
                </button>
              )
            ) : (
              onPin && (
                <button
                  type="button"
                  className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors text-left"
                  onClick={() => {
                    setMenuOpen(false)
                    onPin(message)
                  }}
                >
                  <Pin size={14} className="text-[#C8B89A]" />
                  <span>Pin message</span>
                </button>
              )
            )}
            {isMine && onEdit && !isDeleted && !message.isVoice && !isViewOnceMedia && (
              <button
                type="button"
                className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)] transition-colors text-left"
                onClick={() => {
                  setMenuOpen(false)
                  onEdit(message)
                }}
              >
                <Pencil size={14} className="text-[#C8B89A]" />
                <span>Edit</span>
              </button>
            )}
            {onDelete && (
              <>
                <button
                  type="button"
                  className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[#FF453A] hover:bg-[#FF453A]/10 transition-colors text-left"
                  onClick={() => {
                    setMenuOpen(false)
                    onDelete(message, 'me')
                  }}
                >
                  <Trash2 size={14} />
                  <span>Delete for me</span>
                </button>
                {isMine && (
                  <button
                    type="button"
                    className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-[#FF453A] hover:bg-[#FF453A]/10 transition-colors text-left font-medium"
                    onClick={() => {
                      setMenuOpen(false)
                      onDelete(message, 'everyone')
                    }}
                  >
                    <Trash2 size={14} />
                    <span>Delete for everyone</span>
                  </button>
                )}
              </>
            )}
          </div>
        )}

        {/* Sender Identity in Group Chat */}
        {!isMine && isGroup && firstInGroup && (
          <div className="flex items-center gap-2 mb-1.5 px-1 select-none">
            <Avatar
              size="xs"
              name={message.senderName || 'Member'}
              avatarUrl={message.senderAvatarUrl}
              className="shrink-0 rounded-full ring-1 ring-[#DEC9B2]/20 shadow-sm"
            />
            <span className="text-[11px] font-semibold text-[#DEC9B2] tracking-wide">
              {message.senderName || (message.senderId ? `User ${message.senderId.slice(0, 8)}` : 'Member')}
            </span>
          </div>
        )}

        {/* Quoted Reply Banner */}
        {message.replySnippet && (
          <button
            type="button"
            onClick={() => onScrollToMessage && message.replyToId && onScrollToMessage(message.replyToId)}
            className={`w-full mb-1 px-3 py-1.5 rounded-lg border-l-2 border-[#DEC9B2] bg-[rgba(24,20,16,0.6)] backdrop-blur-md text-xs cursor-pointer hover:bg-[rgba(24,20,16,0.8)] transition-colors ${
              isMine ? 'text-right' : 'text-left'
            }`}
          >
            <span className="text-[10px] font-semibold text-[#DEC9B2] block">
              {message.replySnippet.senderName || 'Reply'}
            </span>
            <span className="text-[#9C978E] truncate block text-[11px]">
              {message.replySnippet.text}
            </span>
          </button>
        )}

        {/* Forwarded Header */}
        {message.isForwarded && (
          <div className="flex items-center gap-1 text-[11px] text-[#DEC9B2] italic mb-1 px-1">
            <CornerUpRight size={12} />
            <span>Forwarded from {message.forwardedFromSender || 'Contact'}</span>
          </div>
        )}

        {/* Deleted Message */}
        {isDeleted ? (
          <div className={`message-bubble ${isMine ? 'bubble-outgoing' : 'bubble-incoming'} opacity-60 italic`}>
            <p className="message-text text-xs flex items-center gap-1.5 text-[#827E76]">
              <AlertCircle size={13} />
              <span>This message was deleted</span>
            </p>
            <div className="message-footer">
              <time className="message-time">{message.time}</time>
            </div>
          </div>
        ) : message.isVoice ? (
          /* Voice Message Player */
          <div className={`message-bubble ${isMine ? 'bubble-outgoing' : 'bubble-incoming'} p-3 min-w-[220px]`}>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={toggleVoicePlayback}
                className="w-10 h-10 rounded-full bg-[#DEC9B2] text-[#14110E] hover:bg-[#EAD8C3] active:scale-95 transition-all flex items-center justify-center shrink-0 shadow-sm"
                aria-label={isPlayingVoice ? 'Pause voice message' : 'Play voice message'}
              >
                {isPlayingVoice ? <Pause size={18} fill="#14110E" /> : <Play size={18} fill="#14110E" className="ml-0.5" />}
              </button>

              <div className="flex-1 flex flex-col gap-1.5">
                {/* Waveform Visualization */}
                <div className="flex items-center gap-1 h-8">
                  {(message.voiceWaveform || [0.2, 0.4, 0.7, 0.9, 0.6, 0.4, 0.5, 0.8, 1.0, 0.7, 0.4, 0.3, 0.6, 0.8, 0.5, 0.3, 0.2, 0.4, 0.6, 0.5]).map((bar, i, arr) => {
                    const isPlayed = i / arr.length <= voiceProgress
                    return (
                      <span
                        key={i}
                        className={`w-1 rounded-full transition-all ${
                          isPlayed ? 'bg-[#DEC9B2]' : 'bg-[rgba(200,184,154,0.25)]'
                        }`}
                        style={{ height: `${Math.max(4, Math.round(bar * 28))}px` }}
                      />
                    )
                  })}
                </div>

                <div className="flex items-center justify-between text-[11px] text-[#827E76] font-mono">
                  <span>
                    {isPlayingVoice
                      ? `${Math.floor(voiceCurrentTime / 60)}:${String(voiceCurrentTime % 60).padStart(2, '0')}`
                      : `${Math.floor((message.voiceDuration || 0) / 60)}:${String((message.voiceDuration || 0) % 60).padStart(2, '0')}`}
                  </span>
                  <button
                    type="button"
                    onClick={cyclePlaybackSpeed}
                    className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-[rgba(200,184,154,0.12)] text-[#DEC9B2] hover:bg-[rgba(200,184,154,0.2)] transition-colors"
                  >
                    {playbackSpeed}x
                  </button>
                </div>
              </div>
            </div>

            <div className="message-footer mt-1.5">
              <time className="message-time">{message.time}</time>
              {message.isPinned && <Pin size={11} className="text-[#DEC9B2]" />}
              {isMine && (
                <span className={`message-status-icon status-${message.status || (message.read ? 'read' : 'delivered')}`}>
                  {message.read ? <CheckCheck size={14} /> : <Check size={14} />}
                </span>
              )}
            </div>
          </div>
        ) : isViewOnceMedia ? (
          /* View Once Media Card */
          <div className={`message-bubble ${isMine ? 'bubble-outgoing' : 'bubble-incoming'} p-3.5 min-w-[210px]`}>
            {isViewOnceConsumed ? (
              <div className="flex items-center gap-2.5 text-xs text-[#827E76] italic py-1">
                <Flame size={18} className="text-[#827E76]" />
                <div>
                  <span className="font-medium text-[#A09B93] block">View Once Media</span>
                  <span className="text-[11px]">Opened and expired</span>
                </div>
              </div>
            ) : isMine ? (
              <div className="flex items-center gap-3 py-1 opacity-80">
                <div className="w-9 h-9 rounded-full bg-[#DEC9B2]/15 border border-[#DEC9B2]/30 text-[#DEC9B2] flex items-center justify-center shrink-0">
                  <Flame size={18} />
                </div>
                <div>
                  <span className="text-xs font-semibold text-[#F2EFE8] block">
                    View Once Media
                  </span>
                  <span className="text-[11px] text-[#A09B93]">Sent • Recipient can open once</span>
                </div>
              </div>
            ) : (
              <button
                type="button"
                disabled={openingViewOnce}
                onClick={handleOpenViewOnce}
                className="w-full flex items-center gap-3 py-1 group/vo text-left disabled:opacity-60"
              >
                <div className="w-9 h-9 rounded-full bg-[#DEC9B2]/15 border border-[#DEC9B2]/30 text-[#DEC9B2] flex items-center justify-center shrink-0 group-hover/vo:bg-[#DEC9B2]/25 transition-colors">
                  <Flame size={18} />
                </div>
                <div>
                  <span className="text-xs font-semibold text-[#F2EFE8] block group-hover/vo:text-[#DEC9B2] transition-colors">
                    View Once Media
                  </span>
                  <span className="text-[11px] text-[#DEC9B2]">
                    {openingViewOnce
                      ? 'Opening securely...'
                      : mediaLoadError
                        ? 'Expired or unavailable'
                        : 'Tap to open once'}
                  </span>
                </div>
              </button>
            )}

            <div className="message-footer mt-2">
              <time className="message-time">{message.time}</time>
              {isMine && (
                <span className={`message-status-icon status-${message.status || (message.read ? 'read' : 'delivered')}`}>
                  {message.read ? <CheckCheck size={14} /> : <Check size={14} />}
                </span>
              )}
            </div>
          </div>
        ) : message.attachment ? (
          /* Standard Attachment */
          <div className="message-attachment-card">
            {mediaUrl && (message.attachmentDetails?.mimeType?.startsWith('image/') || !message.attachmentDetails?.mimeType) ? (
              <button
                type="button"
                className="attachment-thumb-wrap is-clickable"
                onClick={handlePreview}
                aria-label={`Preview ${message.attachmentDetails?.name ?? 'image'}`}
                title="Click to preview full media"
              >
                <img
                  src={mediaUrl}
                  alt={message.attachmentDetails?.name ?? 'attachment'}
                  className="attachment-thumb"
                  draggable={false}
                />
              </button>
            ) : isLoadingMedia ? (
              <div className="attachment-icon-fallback">
                <Loader2 size={20} className="spin-slow" />
              </div>
            ) : (
              <div className="attachment-icon-fallback">
                <FileText size={20} />
              </div>
            )}
            <div
              className={`attachment-meta ${mediaUrl ? 'is-clickable' : ''}`}
              onClick={mediaUrl ? handlePreview : undefined}
              onKeyDown={
                mediaUrl
                  ? (e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        handlePreview()
                      }
                    }
                  : undefined
              }
              role={mediaUrl ? 'button' : undefined}
              tabIndex={mediaUrl ? 0 : undefined}
              title={mediaUrl ? 'Click to preview' : undefined}
            >
              <span className="attachment-name">
                {message.attachmentDetails?.name ?? message.text}
              </span>
              <span className="attachment-size">
                {message.attachmentDetails?.size ?? 'Attachment'}
              </span>
            </div>
            <button
              type="button"
              className="attachment-download-btn"
              aria-label={`Download ${message.attachmentDetails?.name ?? 'file'}`}
              title="Download file"
              onClick={handleDownload}
            >
              <Download size={16} />
            </button>
          </div>
        ) : (
          /* Standard Text Bubble */
          <div className={`message-bubble ${isMine ? 'bubble-outgoing' : 'bubble-incoming'}`}>
            {message.decryptionStatus === 'pending' ? (
              <p className="message-text flex items-center gap-2 text-xs italic text-[#DEC9B2]">
                <Loader2 size={13} className="spin-slow animate-spin" />
                <span>Decrypting message...</span>
              </p>
            ) : message.decryptionStatus === 'key_unavailable' ? (
              <div className="flex flex-col gap-1 py-0.5">
                <p className="message-text flex items-center gap-1.5 text-xs text-amber-300 font-medium">
                  <Lock size={13} className="shrink-0" />
                  <span>Key Unavailable</span>
                </p>
                <p className="text-[11px] text-[#9C978E] leading-relaxed">
                  Message encrypted with a one-time prekey not available on this device.
                </p>
              </div>
            ) : message.decryptionStatus === 'invalid_signature' ? (
              <div className="flex flex-col gap-1 py-0.5">
                <p className="message-text flex items-center gap-1.5 text-xs text-red-400 font-medium">
                  <ShieldAlert size={13} className="shrink-0" />
                  <span>Signature Verification Failed</span>
                </p>
                <p className="text-[11px] text-[#9C978E] leading-relaxed">
                  Could not verify sender cryptographic signature.
                </p>
              </div>
            ) : message.decryptionStatus === 'unsupported_version' ? (
              <div className="flex flex-col gap-1 py-0.5">
                <p className="message-text flex items-center gap-1.5 text-xs text-amber-300 font-medium">
                  <HelpCircle size={13} className="shrink-0" />
                  <span>Unsupported Protocol</span>
                </p>
                <p className="text-[11px] text-[#9C978E] leading-relaxed">
                  Message encrypted using an unsupported encryption version.
                </p>
              </div>
            ) : message.decryptionStatus === 'auth_failed' || (message.decryptionStatus === 'failed' && message.text === '[Encrypted message]') ? (
              <div className="flex flex-col gap-1 py-0.5">
                <p className="message-text flex items-center gap-1.5 text-xs text-red-400 font-medium">
                  <ShieldAlert size={13} className="shrink-0" />
                  <span>Decryption Failed</span>
                </p>
                <p className="text-[11px] text-[#9C978E] leading-relaxed">
                  {message.decryptionError || 'Message ciphertext is corrupt or authentication tag mismatch.'}
                </p>
              </div>
            ) : (
              <p className="message-text">{message.text}</p>
            )}
            <div className="message-footer">
              <time className="message-time">{message.time}</time>
              {message.isEdited && <span className="text-[10px] text-[#827E76] font-sans">(edited)</span>}
              {message.isPinned && <Pin size={11} className="text-[#DEC9B2]" />}
              {isMine && (
                <span
                  className={`message-status-icon status-${message.status || (message.read ? 'read' : 'delivered')}`}
                  aria-label={message.status || (message.read ? 'Read' : 'Delivered')}
                  title={
                    message.status === 'failed'
                      ? 'Message failed to send — click retry'
                      : message.status === 'pending'
                        ? 'Sending message...'
                        : message.read
                          ? 'Read'
                          : 'Delivered'
                  }
                >
                  {message.status === 'pending' ? (
                    <Clock size={13} className="status-clock-pulse" />
                  ) : message.status === 'failed' ? (
                    <AlertCircle size={13} className="status-alert-icon" />
                  ) : message.read ? (
                    <CheckCheck size={14} />
                  ) : (
                    <Check size={14} />
                  )}
                </span>
              )}
            </div>
          </div>
        )}

        {/* Message Reactions Pills */}
        {message.reactions && message.reactions.length > 0 && (
          <div className={`flex flex-wrap items-center gap-1 mt-1 ${isMine ? 'justify-end' : 'justify-start'}`}>
            {message.reactions.map((r) => (
              <button
                key={r.reaction}
                type="button"
                onClick={() => onReact && onReact(message, r.reaction)}
                className={`flex items-center gap-1 px-2 py-0.5 rounded-full text-xs transition-all ${
                  r.reactedByMe
                    ? 'bg-[rgba(200,184,154,0.22)] border border-[rgba(200,184,154,0.4)] text-[#F2EFE8]'
                    : 'bg-[rgba(24,20,16,0.7)] border border-[rgba(200,184,154,0.12)] text-[#9C978E] hover:text-[#F2EFE8]'
                }`}
                title={`${r.count} reaction${r.count > 1 ? 's' : ''}`}
              >
                <span>{r.reaction}</span>
                <span className="text-[10px] font-semibold">{r.count}</span>
              </button>
            ))}
          </div>
        )}

        {message.status === 'failed' && onRetry && (
          <button
            type="button"
            className="message-retry-btn"
            onClick={() => onRetry(message)}
            title="Retry sending message"
          >
            Retry
          </button>
        )}
      </div>
    </div>
  )
})

export function TypingIndicator() {
  return (
    <div className="message-row is-incoming typing-row">
      <div className="message-bubble bubble-incoming typing-bubble" aria-label="Contact is typing">
        <span className="typing-dot dot-1" />
        <span className="typing-dot dot-2" />
        <span className="typing-dot dot-3" />
      </div>
    </div>
  )
}

export interface MessageListProps {
  messages: Message[]
  isTyping?: boolean
  isGroup?: boolean
  onViewMedia?: (media: { url: string; name: string; size?: string; mimeType?: string; type?: 'image' | 'video' | 'file'; isViewOnce?: boolean }) => void
  onViewOnceConsumed?: (message: Message) => void
  onRetry?: (message: Message) => void
  onReply?: (message: Message) => void
  onForward?: (message: Message) => void
  onEdit?: (message: Message) => void
  onDelete?: (message: Message, scope: 'me' | 'everyone') => void
  onReact?: (message: Message, reaction: string) => void
  onPin?: (message: Message) => void
  onUnpin?: (message: Message) => void
  onScrollToMessage?: (messageId: string | number) => void
}

export const MessageList = memo(function MessageList({
  messages,
  isTyping = false,
  isGroup = false,
  onViewMedia,
  onViewOnceConsumed,
  onRetry,
  onReply,
  onForward,
  onEdit,
  onDelete,
  onReact,
  onPin,
  onUnpin,
  onScrollToMessage,
}: MessageListProps) {
  return (
    <div className="message-list-content">
      {messages.map((message, index) => {
        const prev = messages[index - 1]
        const next = messages[index + 1]
        const sameSenderAsPrev = Boolean(
          prev &&
          prev.mine === message.mine &&
          (!isGroup || (prev.senderId && message.senderId ? prev.senderId === message.senderId : prev.senderName === message.senderName))
        )
        const sameSenderAsNext = Boolean(
          next &&
          next.mine === message.mine &&
          (!isGroup || (next.senderId && message.senderId ? next.senderId === message.senderId : next.senderName === message.senderName))
        )
        const firstInGroup = !sameSenderAsPrev
        const lastInGroup = !sameSenderAsNext

        return (
          <MessageBubble
            key={message.id}
            message={message}
            firstInGroup={firstInGroup}
            lastInGroup={lastInGroup}
            isGroup={isGroup}
            onViewMedia={onViewMedia}
            onViewOnceConsumed={onViewOnceConsumed}
            onRetry={onRetry}
            onReply={onReply}
            onForward={onForward}
            onEdit={onEdit}
            onDelete={onDelete}
            onReact={onReact}
            onPin={onPin}
            onUnpin={onUnpin}
            onScrollToMessage={onScrollToMessage}
          />
        )
      })}

      {isTyping && <TypingIndicator />}
    </div>
  )
})
