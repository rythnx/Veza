import * as React from 'react'
import { X } from 'lucide-react'

export interface DialogProps {
  title: string
  children: React.ReactNode
  onClose: () => void
  isOpen?: boolean
  className?: string
  maxWidth?: string | number
}

const TAILWIND_MAX_WIDTHS: Record<string, string> = {
  'max-w-sm': '24rem',
  'max-w-md': '28rem',
  'max-w-lg': '32rem',
  'max-w-xl': '36rem',
  'max-w-2xl': '42rem',
  'max-w-3xl': '48rem',
}

function normalizeMaxWidth(maxWidth?: string | number): string | undefined {
  if (maxWidth === undefined || maxWidth === '') return undefined
  if (typeof maxWidth === 'number') return `${maxWidth}px`
  return TAILWIND_MAX_WIDTHS[maxWidth] ?? maxWidth
}

export function Dialog({ title, children, onClose, isOpen = true, className, maxWidth }: DialogProps) {
  React.useEffect(() => {
    if (!isOpen) return
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [isOpen, onClose])

  if (!isOpen) return null

  const resolvedMaxWidth = normalizeMaxWidth(maxWidth)

  return (
    <div
      className="dialog-overlay"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <section
        className={`dialog-panel ${className ?? ''}`}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        style={resolvedMaxWidth ? { maxWidth: resolvedMaxWidth } : undefined}
      >
        <header className="dialog-header">
          <h2>{title}</h2>
          <button
            type="button"
            className="dialog-close-btn dialog-close-button"
            aria-label="Close dialog"
            onClick={onClose}
          >
            <X size={16} />
          </button>
        </header>
        <div className="dialog-body">
          {children}
        </div>
      </section>
    </div>
  )
}
