export interface BrandMarkProps {
  compact?: boolean
  size?: number
  showWordmark?: boolean
  className?: string
}

export function BrandMark({ compact = false, size, showWordmark, className }: BrandMarkProps) {
  return (
    <span
      className={`brand-lockup ${compact ? 'brand-compact' : ''} ${className ?? ''}`}
      aria-label="VEZA"
      style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}
    >
      <span
        className={`brand-image-crop ${compact ? 'brand-image-mark' : ''}`}
        style={size ? { width: size, height: size } : undefined}
      >
        <img
          src="/brand/veza-mark.png"
          alt="VEZA"
          style={size ? { width: size, height: size, objectFit: 'contain' } : undefined}
        />
      </span>
      {showWordmark && (
        <span
          className="brand-wordmark"
          style={{
            fontFamily: 'var(--font-ui)',
            letterSpacing: '0.18em',
            color: '#F2EFE8',
            fontWeight: 700,
            fontSize: '15px',
          }}
        >
          VEZA
        </span>
      )}
    </span>
  )
}
