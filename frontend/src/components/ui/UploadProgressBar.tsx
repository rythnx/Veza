import React from 'react'
import { X, RefreshCw, CheckCircle2, FileText, Image as ImageIcon, Video, Music } from 'lucide-react'
import {
  type UploadProgressState,
  formatBytes,
  formatSpeed,
  formatEstimatedTime,
} from '../../utils/uploadTracker'

export interface UploadProgressBarProps {
  progress: UploadProgressState
  onCancel?: () => void
  onRetry?: () => void
}

export const UploadProgressBar: React.FC<UploadProgressBarProps> = ({
  progress,
  onCancel,
  onRetry,
}) => {
  const isImage = /\.(jpe?g|png|webp|gif|svg)$/i.test(progress.fileName)
  const isVideo = /\.(mp4|webm|mov|mkv)$/i.test(progress.fileName)
  const isAudio = /\.(webm|mp3|ogg|wav|m4a|aac)$/i.test(progress.fileName)

  const speedStr = formatSpeed(progress.speedBytesPerSec)
  const estTimeStr = formatEstimatedTime(progress.estimatedRemainingSec)

  const statusText =
    progress.status === 'processing'
      ? 'Storing securely...'
      : progress.status === 'completed'
      ? 'Uploaded'
      : progress.status === 'failed'
      ? progress.error || 'Upload failed'
      : `Uploading ${progress.fileName} — ${progress.percentage}%`

  const bytesText =
    progress.status === 'failed'
      ? 'Tap retry to resume'
      : `${formatBytes(progress.loadedBytes)} / ${formatBytes(progress.totalBytes || progress.fileSize)}`

  return (
    <div
      className="upload-progress-card p-3 rounded-2xl bg-[rgba(24,19,24,0.92)] border border-[rgba(200,184,154,0.22)] backdrop-blur-2xl shadow-xl flex flex-col gap-2 select-none animate-in fade-in zoom-in-95"
      role="progressbar"
      aria-valuenow={progress.percentage}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-label={`Upload progress: ${progress.fileName}`}
    >
      <div className="flex items-center justify-between gap-3 min-w-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-xl bg-[rgba(200,184,154,0.12)] border border-[rgba(200,184,154,0.2)] flex items-center justify-center shrink-0 text-[#DEC9B2]">
            {isImage ? (
              <ImageIcon size={16} />
            ) : isVideo ? (
              <Video size={16} />
            ) : isAudio ? (
              <Music size={16} />
            ) : (
              <FileText size={16} />
            )}
          </div>
          <div className="flex flex-col min-w-0">
            <span className="text-xs font-semibold text-[#F5EFEB] truncate">
              {progress.fileName}
            </span>
            <div className="flex items-center gap-1.5 text-[11px] text-[#8E867E]">
              <span className="font-mono text-[#C4BCB3]">{bytesText}</span>
              {speedStr && progress.status === 'uploading' && (
                <>
                  <span>·</span>
                  <span className="font-mono text-[#DEC9B2]">{speedStr}</span>
                </>
              )}
              {estTimeStr && progress.status === 'uploading' && (
                <>
                  <span>·</span>
                  <span>{estTimeStr}</span>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {progress.status === 'failed' && (
            <>
              {onRetry && (
                <button
                  type="button"
                  onClick={onRetry}
                  className="p-1.5 rounded-lg text-[#DEC9B2] hover:bg-[rgba(200,184,154,0.12)] transition-colors"
                  title="Retry upload"
                  aria-label="Retry upload"
                >
                  <RefreshCw size={15} />
                </button>
              )}
              {onCancel && (
                <button
                  type="button"
                  onClick={onCancel}
                  className="p-1.5 rounded-lg text-[#8E867E] hover:text-[#FF453A] hover:bg-[rgba(255,69,58,0.1)] transition-colors"
                  title="Dismiss"
                  aria-label="Dismiss failed upload"
                >
                  <X size={15} />
                </button>
              )}
            </>
          )}

          {progress.status === 'uploading' && onCancel && (
            <button
              type="button"
              onClick={onCancel}
              className="p-1.5 rounded-lg text-[#8E867E] hover:text-[#F5EFEB] hover:bg-[rgba(200,184,154,0.1)] transition-colors"
              title="Cancel upload"
              aria-label="Cancel upload"
            >
              <X size={15} />
            </button>
          )}

          {progress.status === 'processing' && (
            <div className="w-4 h-4 border-2 border-[#C8B89A]/30 border-t-[#C8B89A] rounded-full animate-spin mr-1" />
          )}

          {progress.status === 'completed' && (
            <CheckCircle2 size={16} className="text-[#34C759] mr-1" />
          )}
        </div>
      </div>

      {/* Progress Bar Track */}
      <div className="w-full h-1.5 rounded-full bg-[rgba(200,184,154,0.14)] overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-150 ${
            progress.status === 'failed'
              ? 'bg-[#FF453A]'
              : progress.status === 'completed'
              ? 'bg-[#34C759]'
              : 'bg-[#C8B89A]'
          }`}
          style={{ width: `${Math.max(3, Math.min(100, progress.percentage))}%` }}
        />
      </div>

      <div className="flex items-center justify-between text-[10px] text-[#8E867E]">
        <span className={progress.status === 'failed' ? 'text-[#FF453A]' : ''}>
          {statusText}
        </span>
        <span className="font-mono font-medium text-[#DEC9B2]">
          {progress.percentage}%
        </span>
      </div>
    </div>
  )
}
