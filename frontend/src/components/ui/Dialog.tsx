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
        style={maxWidth ? { maxWidth } : undefined}
      >
        <header className="dialog-header">
          <h2>{title}</h2>
          <button
            className="dialog-close-button"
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
