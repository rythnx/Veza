import { useEffect, useState } from 'react'
import { X, Download, ZoomIn, ZoomOut, FileText, Film } from 'lucide-react'

export interface MediaItem {
  url: string
  name: string
  size?: string
  mimeType?: string
  type?: 'image' | 'video' | 'document' | 'file'
  isViewOnce?: boolean
}

export interface MediaViewerProps {
  media: MediaItem | null
  onClose: () => void
}

export function MediaViewer({ media, onClose }: MediaViewerProps) {
  const [zoomedMediaUrl, setZoomedMediaUrl] = useState<string | null>(null)
  const zoomed = Boolean(media?.url && zoomedMediaUrl === media.url)

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [onClose])

  if (!media) return null

  const isVideo = media.type === 'video' || (media.mimeType && media.mimeType.startsWith('video/'))
  const isImage =
    media.type === 'image' ||
    Boolean(media.mimeType && media.mimeType.startsWith('image/')) ||
    (!isVideo && (!media.type || media.type === 'file') && /\.(png|jpe?g|webp|gif|svg|avif)$/i.test(media.url || media.name))

  const handleToggleZoom = () => {
    setZoomedMediaUrl(zoomed ? null : media.url)
  }

  const handleDownload = () => {
    if (media.isViewOnce) return
    if (media.url) {
      const a = document.createElement('a')
      a.href = media.url
      a.download = media.name || 'veza-media'
      a.click()
    }
  }

  return (
    <div
      className="media-viewer-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={`Media viewer: ${media.name}`}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <header className="media-viewer-header">
        <div className="media-viewer-meta">
          <span className="media-viewer-filename">{media.name}</span>
          {media.size && <span className="media-viewer-size">{media.size}</span>}
        </div>

        <div className="media-viewer-actions">
          {isImage && (
            <button
              type="button"
              className="media-action-tool"
              aria-label={zoomed ? 'Zoom out' : 'Zoom in'}
              onClick={handleToggleZoom}
              title={zoomed ? 'Fit to screen' : 'Zoom 1.5x'}
            >
              {zoomed ? <ZoomOut size={18} /> : <ZoomIn size={18} />}
            </button>
          )}

          {!media.isViewOnce && (
            <button
              type="button"
              className="media-action-tool"
              aria-label="Download media"
              onClick={handleDownload}
              title="Download file"
            >
              <Download size={18} />
            </button>
          )}

          <button
            type="button"
            className="media-action-tool is-close"
            aria-label="Close viewer (Esc)"
            onClick={onClose}
            title="Close (Esc)"
          >
            <X size={20} />
          </button>
        </div>
      </header>

      <main className="media-viewer-stage" onClick={(e) => { if (e.target === e.currentTarget) onClose() }}>
        {isImage ? (
          <div className={`media-image-container ${zoomed ? 'is-zoomed' : ''}`}>
            <img
              src={media.url}
              alt={media.name}
              className="media-viewer-image"
              draggable={false}
              onClick={handleToggleZoom}
              onContextMenu={(e) => { if (media.isViewOnce) e.preventDefault() }}
              onDragStart={(e) => { if (media.isViewOnce) e.preventDefault() }}
            />
          </div>
        ) : isVideo ? (
          <div className="media-video-container">
            <video
              src={media.url}
              controls
              controlsList={media.isViewOnce ? 'nodownload noremoteplayback' : 'nodownload'}
              disablePictureInPicture={Boolean(media.isViewOnce)}
              autoPlay
              className="media-viewer-video"
              onContextMenu={(e) => { if (media.isViewOnce) e.preventDefault() }}
            >
              Your browser does not support HTML5 video.
            </video>
          </div>
        ) : (
          <div className="media-document-card">
            <div className="document-card-icon">
              {isVideo ? <Film size={48} /> : <FileText size={48} />}
            </div>
            <h3 className="document-card-title">{media.name}</h3>
            {media.size && <p className="document-card-size">{media.size}</p>}
            {!media.isViewOnce && (
              <button
                type="button"
                className="document-download-cta"
                onClick={handleDownload}
              >
                <Download size={16} />
                <span>Download File</span>
              </button>
            )}
          </div>
        )}
      </main>
    </div>
  )
}

export default MediaViewer
