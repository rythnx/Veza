import * as React from 'react'

export interface AvatarProps {
  name: string
  initials?: string
  avatarUrl?: string
  color?: string
  size?: 'xs' | 'sm' | 'md' | 'lg' | 'xl'
  online?: boolean
  className?: string
  showEditBadge?: boolean
  onEditClick?: () => void
}

export function Avatar({
  name,
  initials,
  avatarUrl,
  size = 'md',
  online = false,
  className,
  showEditBadge = false,
  onEditClick,
}: AvatarProps) {
  const [failedUrl, setFailedUrl] = React.useState<string | null>(null)

  const fallbackInitials = initials || name
    .split(/[\s@._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]!.toUpperCase())
    .join('') || 'VZ'

  const hasImage = Boolean(avatarUrl) && failedUrl !== avatarUrl

  return (
    <div className={`avatar-container avatar-${size} ${className ?? ''}`}>
      <span
        className={`avatar ${hasImage ? 'has-image' : 'is-fallback'}`}
        aria-label={name}
      >
        {hasImage ? (
          <img
            src={avatarUrl}
            alt={name}
            className="avatar-img"
            onError={() => setFailedUrl(avatarUrl || null)}
            loading="lazy"
          />
        ) : (
          <span className="avatar-initials">{fallbackInitials}</span>
        )}
      </span>

      {online && <i className="online-dot" aria-label="Online" />}

      {showEditBadge && (
        <button
          type="button"
          className="avatar-edit-badge"
          aria-label="Change profile photo"
          onClick={onEditClick}
        >
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
            <path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z" />
            <path d="m15 5 4 4" />
          </svg>
        </button>
      )}
    </div>
  )
}
